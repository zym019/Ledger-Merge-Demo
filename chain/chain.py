
import hashlib
import json
import os
import threading
import time
import traceback
import re
import subprocess
import urllib.error
import urllib.request

from secp256k1 import B, N, P, privkey_to_pubkey, sign, verify

def derive_user_master(node_salt: str) -> int:
    import keyfile as _kf
    return _kf.derive_user_master_priv(node_salt, N)


def derive_user_priv(master: int, user_id: str) -> int:
    seed = f"{master}:uid:{user_id}".encode()
    return int.from_bytes(hashlib.sha256(seed).digest(), "big") % N or 1


def derive_user_pub(master: int, user_id: str) -> bytes:
    return privkey_to_pubkey(derive_user_priv(master, user_id))


def is_valid_pubkey(b: bytes) -> bool:
    try:
        if not isinstance(b, (bytes, bytearray)) or len(b) != 65 or b[0] != 0x04:
            return False
        x = int.from_bytes(b[1:33], "big")
        y = int.from_bytes(b[33:], "big")
        return (0 < x < P and 0 < y < P
                and (y * y - x * x * x - B) % P == 0)
    except Exception:
        return False


def classify_recipient(b) -> str:
    if not isinstance(b, (bytes, bytearray)):
        raise ChainError(f"bad recipient field type: {type(b).__name__}")
    b = bytes(b)
    if not b:
        raise ChainError("recipient must not be empty")
    if b[:1] == b"\x04" and len(b) == PUBKEY_BYTES:
        if is_valid_pubkey(b):
            return "pubkey"
        raise ChainError("recipient starts with 0x04 and is 65 bytes long, but is not a valid 256k1 pubkey")
    if b[0:1].isdigit():
        raise ChainError(
            "recipient starts with a digit => treated as pubkey hex, but it is not a 65-byte 04 key"
            f" (got {len(b)} bytes)")
    try:
        _s = b.decode("utf-8")
    except UnicodeDecodeError:
        raise ChainError("userId is not valid UTF-8")
    if OFFLINE_SEP in _s and parse_offline_addr(_s) is None:
        raise ChainError(
            f"userId must not contain {OFFLINE_SEP!r}: it is the offline address separator"
            f" (valid form: {_s.split(OFFLINE_SEP)[0] or 'userId'}~YYYYMMDD~N)")
    if len(b) > USERID_MAX_BYTES:
        raise ChainError(f"userId is abnormally long: {len(b)} bytes")
    return "userid"


from zkcore import zkp
from zkcore import step_xaddr as SXA
from zkcore.hashing import HASH_TAG as _HASH_TAG, HASH_BYTES
ZERO_HEX = "00" * HASH_BYTES
HASH_HEX_LEN = HASH_BYTES * 2
from model import (auth_hash_of, ticket_nonce, ticket_nonce_parts,
                   quote_payload, chain_elem, elem_of, slot_hex, u64_elem)
from model import (Block, Transaction, TxIn, TxOut, UTXO, block_header_hash_hex,
                   canonical, chain_num, fq_bytes, fq_str, fq_to_hex, mark_digest,
                   PUBKEY_BYTES, USERID_MAX_BYTES,
                   recipient_to_json, recipient_from_json, validate_user_id, idx_bits,
                   txid_elems_of_tx_dict, tx_path_sparse,
                   verify_merkle_path, xin_key, xout_key, mark_to_fq,
                   y_block_header_hash_hex, y_included_leaf,
                   blake3_bytes_hex)
from storage import Storage, check_schema
from trust_pin import (TrustPinError, TrustPinStore,
                       fingerprint_of)

_DIAG = os.environ.get("POC_DIAG", "") not in ("", "0", "false", "False")


def state_digest(state: dict) -> str:
    from model import blake3_bytes_hex
    _z0 = state.get("z0")
    if isinstance(_z0, dict):
        _z0_s = ";".join(f"{k}={str(_z0[k]).lower()}" for k in sorted(_z0))
    else:
        _z0_s = ";".join(str(x).lower() for x in (_z0 or []))
    parts = [
        "state_v1",
        f"submitted_height={int(state.get('submitted_height', -1))}",
        "z0=" + _z0_s,
        f"height={int(state.get('state_height', -1))}",
        f"next_idx={int(state.get('next_idx', 0))}",
        f"balance={int(state.get('balance', 0))}",
        f"total_supply={int(state.get('total_supply', 0))}",
        "utxos=" + ";".join(
            f"{u.get('chain_id')}|{u.get('txid')}|{u.get('index')}|"
            f"{u.get('amount')}|{u.get('pubkey')}|{u.get('dst')}|{u.get('slot')}"
            for u in sorted(state.get("utxos") or [],
                            key=lambda d: (str(d.get("chain_id")), str(d.get("txid")),
                                           int(d.get("index", 0))))),
        "spent=" + ";".join(
            f"{c}|{t}|{i}" for c, t, i in sorted(state.get("spent") or [])),
        "xout_seen=" + ";".join(sorted(state.get("xout_seen") or [])),
        "xin_seen=" + ";".join(sorted(
            f"{x[0]}|{x[1]}" if isinstance(x, (list, tuple)) and len(x) == 2
            else str(x)
            for x in (state.get("xin_seen") or ()))),
        "utxo_slots=" + ";".join(
            f"{c}|{t}|{i}|{s}" for c, t, i, s in sorted(state.get("utxo_slots") or [])),
        "imported=" + ";".join(
            str(x) for x in sorted(state.get("imported") or [], key=str)),
        "synced=" + ";".join(
            f"{c}@{h}" for c, h in sorted(state.get("synced") or [])),
    ]
    return blake3_bytes_hex("|".join(parts).encode())


def state_binding(state: dict, header_hash_hex: str) -> str:
    from model import blake3_bytes_hex
    d = state.get("state_digest") or state_digest(state)
    return blake3_bytes_hex(f"binding|{d}|{header_hash_hex}".encode())


def imp_digest(rec: dict) -> str:
    from model import blake3_bytes_hex
    body = {k: v for k, v in (rec or {}).items()
            if k not in ("state_digest", "state_binding", "state_header_hash")}
    return blake3_bytes_hex(b"imp_v1|" + canonical(body))


def imp_binding(rec: dict, x_header_hash_hex: str) -> str:
    from model import blake3_bytes_hex
    d = rec.get("state_digest") or imp_digest(rec)
    return blake3_bytes_hex(
        f"binding|{d}|{str(x_header_hash_hex).lower()}".encode())


_AMT_MAX = 1 << 64

AUTH_EXPIRY_HEIGHT = 86400

MAX_TXS_PER_BLOCK = 1 << SXA.TXDEPTH

DECL_TS_SKEW_MS = 5 * 60 * 1000
DECL_TS_MAX_AGE_MS = 180 * 86400 * 1000


def _ticket_parts_json(nonce) -> dict:
    _none = {"rand": None, "seq": None, "ticket_time": None}
    if not nonce:
        return _none
    try:
        _bts, _rand = ticket_nonce_parts(bytes(nonce))
        return {"rand": _rand, "seq": _rand, "ticket_time": _bts}
    except ValueError:
        return _none


OFFLINE_SEP = "~"
OFFLINE_N_DEFAULT = 90
OFFLINE_N_MAX = 3650


def _expiry_ms_of_ymd(ymd: str) -> int:
    import calendar as _cal
    import time as _t
    _d = _t.strptime(ymd, "%Y%m%d")
    return int((_cal.timegm(_d) + 86400) * 1000)


def _ymd_from_now(days: int = 90) -> str:
    import time as _t
    return _t.strftime("%Y%m%d", _t.gmtime(_t.time() + days * 86400))


def parse_offline_addr(addr):
    s = str(addr or "")
    _parts = s.split(OFFLINE_SEP)
    if len(_parts) != 3:
        return None
    _main, _ymd, _ns = _parts
    if not _main or _main[0].isdigit():
        return None
    if len(_ymd) != 8 or not _ymd.isdigit() or not _ymd.isascii():
        return None
    if not _ns.isdigit() or not _ns.isascii() or len(_ns) > 4:
        return None
    _n = int(_ns)
    if not (1 <= _n <= OFFLINE_N_MAX):
        return None
    try:
        _exp_ms = _expiry_ms_of_ymd(_ymd)
    except ValueError:
        return None
    _n_ms = _n * 86400000
    return {"main": _main, "time_ymd": _ymd, "n_days": _n,
            "expiry_ms": _exp_ms, "sweep_ms": _exp_ms + _n_ms,
            "n_ms": _n_ms, "key_id": s}


def offline_addr_of(main, time_ymd=None, n_days: int = OFFLINE_N_DEFAULT) -> str:
    _main = str(main or "")
    if not _main:
        raise ValueError("offline main must not be empty")
    if _main[0].isdigit():
        raise ValueError("offline main must not start with a digit (that space is reserved for pubkey hex): %r" % _main)
    if OFFLINE_SEP in _main:
        raise ValueError("offline main must not contain %r (the offline address separator): %r"
                         % (OFFLINE_SEP, _main))
    _n = int(n_days)
    if not (1 <= _n <= OFFLINE_N_MAX):
        raise ValueError("offline N must be within [1, %d] days: %d" % (OFFLINE_N_MAX, _n))
    _ymd = str(time_ymd or _ymd_from_now(_n))
    if len(_ymd) != 8 or not _ymd.isdigit() or not _ymd.isascii():
        raise ValueError("offline date must be 8-digit YYYYMMDD: %r" % _ymd)
    try:
        _expiry_ms_of_ymd(_ymd)
    except ValueError as e:
        raise ValueError("invalid offline date: %r (%s)" % (_ymd, e))
    _addr = f"{_main}{OFFLINE_SEP}{_ymd}{OFFLINE_SEP}{_n}"
    if parse_offline_addr(_addr) is None:
        raise ValueError("offline address self-check failed (built an unparsable address): %r" % _addr)
    return _addr


def _decl_key(addr, nonce) -> str:
    _a = bytes(addr)
    _n = nonce if isinstance(nonce, (bytes, bytearray)) else _hex32(nonce)
    return f"{recipient_to_json(_a)}:{bytes(_n).hex()}"


def _decl_key_legacy(addr, nonce) -> str:
    _a = bytes(addr)
    _n = nonce if isinstance(nonce, (bytes, bytearray)) else _hex32(nonce)
    return f"{_a.hex()}:{bytes(_n).hex()}"


def _hex32(v):
    if v is None:
        return None
    return bytes.fromhex(v) if isinstance(v, str) else bytes(v)


def _subject_matches(handle: str, subject: str) -> bool:
    if len(handle) == 130:
        return str(subject).lower() == handle.lower()
    return str(subject) == handle


def _hx(x, n: int = 16) -> str:
    if isinstance(x, (bytes, bytearray)):
        h = bytes(x).hex()
        return (h[:n] + "…") if len(h) > n else h
    return str(x)


class ChainError(Exception):
    http_status = 400
    retryable = False

    def __init__(self, msg="", code=None, http_status=None, retryable=None):
        super().__init__(msg)
        self.code = code or "CHAIN_ERROR"
        if http_status is not None:
            self.http_status = int(http_status)
        if retryable is not None:
            self.retryable = bool(retryable)


class CrossChainNeedY(ChainError):
    http_status = 503
    retryable = True


def http_get(url: str, obj=None, timeout: float = 15):
    if obj is not None:
        url += "?" + "&".join(f"{k}={v}" for k, v in obj.items())
    with urllib.request.urlopen(url, timeout=timeout) as r:
        import json
        return json.loads(r.read().decode())


def http_post(url: str, body: dict, headers: dict = None):
    hdr = {"Content-Type": "application/json"}
    hdr.update(headers or {})
    req = urllib.request.Request(url, data=canonical(body),
                                 headers=hdr, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        _raw = ""
        try:
            _raw = e.read().decode("utf-8", "replace")
        except Exception:
            pass
        _msg, _code = (_raw.strip()[:240] or str(e)), None
        try:
            _j = json.loads(_raw)
            if isinstance(_j, dict):
                _msg = str(_j.get("error") or _j.get("reason") or _msg)[:240]
                _c = _j.get("code")
                if isinstance(_c, str) and _c:
                    _code = _c
        except Exception:
            pass
        _ce = ChainError(f"upstream {url} returned {e.code}: {_msg}",
                         code=_code or "UPSTREAM_HTTP")
        _ce.http_status = int(e.code) if 400 <= int(e.code) < 500 else 503
        _ce.retryable = int(e.code) >= 500
        raise _ce from e


_INFRA_ERR_HINTS = (
    "connection refused", "connection reset", "connection aborted",
    "broken pipe", "timed out", "timeout", "temporarily unavailable",
    "cannot connect", "name or service not known",
    "no route to host", "network is unreachable",
)


def _tee_lag_reason(why) -> bool:
    _m = str(why or "")
    return any(_k in _m for _k in ("point 0b", "point 6c", "not contiguous",
                                   "not in the confirmed y prefix",
                                   "no local record for",
                                   "cannot verify prev of y chain segment"))


def _prove_error_is_infra(err: BaseException) -> bool:
    _e, _hop = err, 0
    while _e is not None and _hop < 6:
        if isinstance(_e, (ConnectionError, TimeoutError, OSError,
                           urllib.error.URLError, subprocess.SubprocessError)):
            return True
        _m = str(_e).lower()
        if any(_h in _m for _h in _INFRA_ERR_HINTS):
            return True
        _e = _e.__cause__ or _e.__context__
        _hop += 1
    return False


def _auth_key(tx) -> str:
    return fq_to_hex(auth_hash_of(tx.auth)).lower()


def _y_header_verified(yh) -> dict:
    if not isinstance(yh, dict):
        raise ChainError("y did not return a y block header (SPV requires the full y header)",
                         code="SPV_BAD_YHEADER")
    _miss = [k for k in ("chain_id", "height", "prev", "root_y", "ts")
             if yh.get(k) is None]
    if _miss:
        raise ChainError(f"y header is missing field {_miss} (SPV requires the full y header)",
                         code="SPV_BAD_YHEADER")
    try:
        core = {"chain_id": str(yh["chain_id"]), "height": int(yh["height"]),
                "prev": str(yh["prev"]), "root_y": str(yh["root_y"]),
                "ts": int(yh["ts"])}
        calc = y_block_header_hash_hex(core)
    except Exception as e:
        raise ChainError(f"invalid y header field: {type(e).__name__}: {e}",
                         code="SPV_BAD_YHEADER") from e
    declared = str(yh.get("hash") or "").lower()
    if not declared:
        raise ChainError("y header has no hash field, cannot cross-check header consistency",
                         code="SPV_BAD_YHEADER")
    if declared != calc:
        raise ChainError(
            f"y header is not self-consistent: recomputed {calc[:16]}... != declared {declared[:16]}..."
            " (the header was modified, or it belongs to another tree_y)", code="SPV_BAD_YHEADER")
    return dict(yh, **core, hash=calc)


def _tree_y_of(q: dict, what: str):
    _r = q.get("tree_y_root")
    if not _r:
        raise ChainError(
            f"{what}: y has no block yet (tree_y=null) => cannot prove for now, retry after y seals a block",
            code="WAIT_Y_BLOCK", http_status=503, retryable=True)
    return _r


def _normalize_auth_record(tx, y_height=None) -> None:

    if not isinstance(getattr(tx, "auth", None), dict):
        return
    a = tx.auth
    p = a.get("payload")
    if not isinstance(p, dict):
        inner = a.get("auth")
        p = inner.get("payload") if isinstance(inner, dict) else None
    if not isinstance(p, dict):
        return
    rec = {"payload": p, "leaf": fq_to_hex(auth_hash_of({"payload": p}))}
    _yh = y_height if y_height is not None else a.get("y_height")
    if _yh is not None:
        try:
            rec["y_height"] = int(_yh)
        except (TypeError, ValueError):
            pass
    if isinstance(a.get("sig"), str) and a["sig"]:
        rec["sig"] = a["sig"]
    tx.auth = rec


def _auth_spv_from_y(q: dict) -> dict:
    yh = _y_header_verified(q.get("y_header"))
    idx = int(q["index"])
    yh_h = int(q["y_height"])
    _hs = [slot_hex(x) for x in q["siblings"]]
    _ys = [slot_hex(x) for x in (q.get("tree_y_siblings") or [])]
    _tyr = _tree_y_of(q, "auth SPV")
    if len(_hs) != SXA.YDEPTH or len(_ys) != SXA.TREE_Y_DEPTH:
        raise ChainError(
            f"auth SPV path is incomplete (h_sib {len(_hs)}/{SXA.YDEPTH}, "
            f"tree_y_sib {len(_ys)}/{SXA.TREE_Y_DEPTH}) => y may have just sealed a block, retry shortly",
            code="AUTH_SPV_UNAVAIL", http_status=503, retryable=True)
    return {
        "h_sib": _hs,
        "h_bit": [(idx >> d) & 1 for d in range(SXA.YDEPTH)],
        "y_c": int(chain_elem(yh["chain_id"])),
        "y_h": int(yh["height"]),
        "y_p": slot_hex(yh["prev"]),
        "y_r": slot_hex(yh["root_y"]),
        "y_t": int(yh["ts"]),
        "ybit_sib": _ys,
        "ybit_bit": [(yh_h >> d) & 1 for d in range(SXA.TREE_Y_DEPTH)],
        "y_c_name": str(yh["chain_id"]),
        "y_tee": q.get("y_tee") or {},
        "tree_y_root": slot_hex(_tyr),
        "y_header": yh,
    }


class XChain:
    def __init__(self, cfg: dict, chain_cfg: dict, log=print):
        self.cfg = cfg
        self.params = cfg["params"]
        self.chain_id = chain_cfg["id"]
        self.registered = False
        self.reg_blocked = False
        self.y_url = chain_cfg["y_url"]
        self.self_url = chain_cfg["self_url"]
        self.y_pubkey = cfg["y_pubkey_bytes"]
        self.log = log
        self.tee = None if cfg.get("proof_mode") == "zk" else cfg.get("tee")
        self.user_master = cfg.get("user_master")
        if self.user_master is None:
            self.user_master = derive_user_master(cfg.get("node_salt") or "")
        self.bls_master = cfg.get("bls_master")
        self.bls_pub = None
        try:
            if self.bls_master is None:
                from identity_bls import master_from_seed
                import keyfile as _kf2
                self.bls_master = master_from_seed(
                    _kf2.derive_bls_seed(cfg.get("node_salt") or ""))
            from identity_bls import master_pub
            self.bls_pub = master_pub(int(self.bls_master))
        except Exception:
            self.bls_master, self.bls_pub = None, None
        self._bls_ok = {}
        self._quote_ok = {}
        self.offline_key_days = int(self.params.get("offline_key_days") or 365)
        self.offline_key_expiry = str(self.params.get("offline_key_expiry") or "").strip()
        self.offline_require_b_sig = bool(
            self.params.get("offline_require_b_sig", True))
        self.offline_accts = self._load_offline_accts(
            self.params.get("offline_accounts") or {},
            self.params.get("offline_acct_max_days", 365))
        self._reclaim_at = None
        self._issued = None
        self.utxos = {}
        self.utxo_slots = {}
        self.next_idx = 0
        self.spent = set()
        self.blocks = []
        self.mempool = []
        self.mempool_since = None
        self.block_interval = float(self.params.get("block_interval_sec", 0) or 0)
        self.offline_max_amount = int(
            self.params.get("offline_max_amount", 200) or 0)
        self.offline_min_balance = int(
            self.params.get("offline_min_balance", 500) or 0)
        self.offline_daily_limit = int(
            self.params.get("offline_daily_limit", 10) or 0)
        self.offline_max_expiry_days = int(
            self.params.get("offline_max_expiry_days", 90) or 0)
        self.block_time_sec = float(
            self.params.get("block_time_sec") or self.block_interval or 3.0)
        _n_explicit = int(self.params.get("offline_cycle_blocks") or 0)
        self.offline_cycle_blocks = (
            _n_explicit if _n_explicit > 0
            else (max(1, int(self.offline_max_expiry_days * 86400
                             / max(0.1, float(self.block_time_sec))))
                  if self.offline_max_expiry_days > 0 else 0))
        _per_ms = max(1.0, float(self.block_time_sec) * 1000)
        _base_ms = int(time.time() * 1000)
        for _v in self.offline_accts.values():
            _g = _v.get("grace_blocks")
            if _g is None:
                _g = self.offline_acct_grace_blocks()
            _v["grace_blocks"] = int(_g)
            _v["sweep_height"] = int(_v["expiry_height"]) + int(_g)
            _v["expiry_ms"] = int(_base_ms + max(
                0, int(_v["expiry_height"])) * _per_ms)
            _v["sweep_ms"] = int(_v["expiry_ms"] + int(_g) * _per_ms)
        self._offline_quota = None
        self._fake_now_ms = None
        self.mempool_max = int(self.params.get("mempool_max", 0) or 0)
        self.y_seal_wait = float(self.params.get("y_seal_wait_sec", 10) or 0)
        self._lock = threading.RLock()
        self.xout_seen = set()
        self.xout_pending = set()
        self.xin_seen = {}
        self.xin_pending = set()
        self.auth_seen = set()
        self.used_auth_leaves = set()
        self.total_supply = 0
        self.balance = 0
        self.imported = []
        self.acct_hist = {}
        self.acct_hist_keep = 10
        self.used_decl_nonce = {}
        self.auth_spv = {}
        self._auth_on_y_ok = set()
        self._consolidate_at = -1
        self._claim_sweep_ms = 0
        self.y_inproc = None
        self.synced = set()
        self.txid_index = {}
        self.src_headers = {}
        self.store = Storage(chain_cfg["data_root"], with_ref=True)
        self.ref_dir = self.store.ref_dir
        self._anchor_cycle_blocks()
        self._trust_cfg = str(self.params.get("offline_trust_pub") or "").strip()
        self.trust_pin = TrustPinStore(
            str(self.params.get("offline_trust_pin") or "")
            or os.path.join(self.store.root, "trust_anchor.json"),
            chain_id=self.chain_id, log=log)
        try:
            self.trust_pin.bind_expected(self._trust_cfg, actual_pub=self.bls_pub)
        except TrustPinError as _e:
            raise ChainError(f"trust root self-check failed: {_e}", code=_e.code,
                             http_status=500)
        import keyfile as _kf
        _keys = _kf.load_or_create(self.store.root, self.chain_id,
                                   with_bal=True, log=log,
                                   cfg=(self.cfg.get("node") or self.cfg))
        self.bal_salt = slot_hex(_keys["bal_salt"])
        _gen = chain_cfg.get("genesis_bal_commit")
        if isinstance(_gen, str) and _gen:
            from model import fq_to_hex as _fq_hex
            from zkcore.hashing import hash_elems as _ph
            _expect = _fq_hex(_ph([int(0), self.bal_salt]))
            if _expect != _gen.lower():
                raise ValueError(
                    f"[{self.chain_id}] genesis_bal_commit does not match this node's salt derivation: "
                    f"{_gen[:12]}... != {_expect[:12]}... (node.salt was changed, "
                    f"or the config comes from another deployment)")
        self._gen_witness = {}
        self.submitted_height = -1
        self._z0_checkpoint = None
        self._reconciled = False
        self._submit_fail = 0
        self._last_submit_net = False
        self._prove_fails = {}
        self._stuck = None
        self._last_attest_err = None
        self._tee_lag = None
        self.submit_lag_m = int((chain_cfg.get("submit") or {}).get("lag_m", 0) or 0)
        self.submit_interval = float(self.params.get("submit_interval_sec", 2) or 2)
        self._sync_ok = True
        self._missing_cci = 0
        self._ledger_incomplete = False
        self.peer_urls = {str(k): str(v) for k, v in
                          (self.cfg.get("peer_urls") or {}).items()}
        self._pushed = set()
        self._load_pushed()
        self._pending_cco = set()
        self._tx_group_of = {}
        self._tx_group_seq = {}
        self._tx_group_need = {}
        self._genesis()
        self._build_pending()
        self._sync_ok = False
        self._load_imports()
        self._load_submission_state()
        _wf = os.environ.get("DEMO_TEE_WIT_FROM")
        _wit_from = int(_wf) if str(_wf or "").strip() != "" else self.submitted_height + 1
        if _wit_from <= 0 and str(_wf or "").strip() != "":
            self.log(f"[{self.chain_id}] ⚠ DEMO_TEE_WIT_FROM={_wit_from}:"
                     f"rebuilding the full proving witness (to backfill TEE members); memory grows with block count")
        self._load_from_disk(state_height=-1, wit_from=_wit_from)
        self._load_proofs()
        if self._missing_cci:
            self._ledger_incomplete = True
            self.log(f"[{self.chain_id}] ✗ ledger incomplete: history has {self._missing_cci} cross-chain inputs"
                     f"with no matching local import (y not synced) => block production paused to avoid blocks with wrong balances."
                     f" restart once y is reachable and it rebuilds (cross-chain depends on y anyway; other features are unaffected)")
        self._reconcile_submitted_with_y()

    def _genesis(self):
        self.next_idx = 0
        self.total_supply = 0

    def _load_from_disk(self, state_height: int = -1, wit_from: int = 0):
        from model import tx_tree_root_sparse
        heights = self.store.list_heights()
        if not heights:
            return
        replay_from = state_height + 1 if state_height >= 0 else 0
        prev_hash = ZERO_HEX
        for h in heights:
            if h != len(self.blocks):
                raise ChainError(
                    f"block heights are not contiguous: expected {len(self.blocks)}, found {h} on disk, loading stopped")
            obj = self.store.load_header(h)
            if not obj:
                raise ChainError(f"block header missing: h{h}, loading stopped")
            try:
                check_schema(obj, f"block header h{h}")
            except ValueError as e:
                raise ChainError(str(e))
            _txs_raw = self.store.load_block_txs(h)
            txs = [Transaction.from_json(t) for t in _txs_raw]
            _need_replay = h >= replay_from
            _need_wit = h >= int(wit_from)
            if _need_replay:
                calc_root = tx_tree_root_sparse([t.txid.hex() for t in txs])
                if calc_root != obj.get("txroot"):
                    raise ChainError(
                        f"h{h} tx data does not match the block header: recomputed Merkle root {calc_root[:16]}... "
                        f"!= header txroot {str(obj.get('txroot'))[:16]}..., loading stopped")
            blk = Block(self.chain_id, obj["height"], txs, obj["prev"],
                        ts=int(obj["ts"]))
            blk.auth_spv = {}
            blk.hash = blk.compute_hash()
            if blk.hash.hex() != obj.get("hash"):
                raise ChainError(f"h{h} block header hash is not self-consistent, loading stopped")
            if blk.prev_hex != prev_hash:
                raise ChainError(
                    f"h{h} prev link is wrong: {blk.prev_hex[:16]}... != previous block "
                    f"{prev_hash[:16]}..., loading stopped")
            if _need_wit:
                _wit = {
                    "utxo_tree_in": self._utxo_tree(),
                    "xout_tree_in": self._xout_tree(),
                    "xin_tree_in": self._xin_tree(),
                    "amount_lookup": {u.key(): u.amount for u in self.utxos.values()},
                    "addr_lookup": {u.key(): u.addr for u in self.utxos.values()},
                    "bal_in": self.balance, "next_idx_in": self.next_idx,
                    "cci_dedup": {(self._xin_src(i),
                                   i.ref_txid.hex(), i.index)
                                  for tx in txs for i in tx.inputs
                                  if self._xin_src(i)},
                    "snapshot": self._snapshot_state(), "tee_snap": None,
                }
                if self.tee:
                    from tee_verify import snapshot_state
                    _wit["tee_snap"] = snapshot_state(self)
                self._gen_witness[h] = _wit
            if _need_replay:
                self._load_block_imports(h, txs)
                self._reserve_claim_slots(txs)
                for tx in txs:
                    tx.is_mint = bool(tx.auth) and not tx.inputs
                    tx.is_burn = bool(tx.auth) and not tx.outputs
                    self._execute(tx, blk.ts)
                    self.xout_seen.update(self._tx_xout_keys(tx))
                    self.xin_seen.update(dict(self._tx_xin_pairs(tx)))
                    if tx.auth:
                        self.auth_seen.add(auth_hash_of(tx.auth))
                self._assert_balance_ok()
                if _need_wit:
                    _miss = self._fill_wit_lookups(txs, _wit["amount_lookup"],
                                                   _wit["addr_lookup"])
                    if _miss:
                        self.log(f"[{self.chain_id}] ⚠ h{h} rebuilt witness still lacks amounts: "
                                 f"{self._wit_missing_msg(_miss)} —— "
                                 f"this block will be judged a deterministic failure on submit (it will not silently prove as 0)")
            blk.proof = None
            blk.mark = obj.get("mark")
            blk.tee = obj.get("tee")
            blk.auths = obj.get("auths") or []
            blk.auth_spv = {}
            _ai = 0
            for _tx in blk.txs:
                if (_tx.auth or {}).get("payload") is None:
                    continue
                if _ai < len(blk.auths):
                    _spv = (blk.auths[_ai] or {}).get("spv")
                    if _spv:
                        blk.auth_spv[_auth_key(_tx)] = _spv
                    _ai += 1
            self.blocks.append(blk)
            self._register_cco(blk)
            prev_hash = blk.hash.hex()
        self._prune_decl_nonces(hh=len(self.blocks))
        if heights:
            self.log(f"[{self.chain_id}] replaying {len(heights)} blocks (all executed; "
                     f"re-proving depends on {len(self._gen_witness)} blocks, h>={int(wit_from)})")
        self.txid_index = {}
        for b in self.blocks:
            for i, t in enumerate(b.txs):
                self.txid_index[t.txid.hex()] = (b.height, i)
        _orph = self.store.cleanup_orphan_data(heights)
        if _orph:
            self.log(f"[{self.chain_id}] cleaned up { _orph } orphan tx files"
                     f" (no matching block header; usually from a crash mid-persist last time)")
        if self.blocks:
            self.log(f"[{self.chain_id}] locally recovered {len(self.blocks)} blocks / "
                     f"{len(self.txid_index)} txs ({self.store.data_dir})")


    @staticmethod
    def _window(total: int, frm, lim):
        lim = int(lim or 0)
        if lim <= 0:
            lim = total
        if frm is None:
            frm = max(0, total - lim)
        frm = min(max(0, int(frm)), total)
        return frm, max(0, min(lim, total - frm))

    def block_summaries(self, frm=None, limit=200) -> dict:
        with self._lock:
            total = len(self.blocks)
            f, n = self._window(total, frm, limit)
            items = [{"height": b.height, "hash": b.hash.hex(), "prev": b.prev_hex,
                      "remarks": [t.remark for t in b.txs],
                      "txs": [t.txid.hex() for t in b.txs]}
                     for b in self.blocks[f:f + n]]
        return {"total": total, "from": f, "count": n, "blocks": items}

    def state(self, blocks_from=None, blocks_limit=200,
              utxos_from=None, utxos_limit=1000) -> dict:
        with self._lock:
            _ul = list(self.utxos.values())
            nb = len(self.blocks)
            bf, bl = self._window(nb, blocks_from, blocks_limit)
            uf, ul = self._window(len(_ul), utxos_from, utxos_limit)
            return {
                "chain_id": self.chain_id, "height": nb,
                "utxo_count": len(self.utxos), "mempool": len(self.mempool),
                "total_supply": self.total_supply,
                "balance": self.balance,
                "blocks": [{"height": b.height, "hash": b.hash.hex(),
                            "prev": b.prev_hex,
                            "remarks": [t.remark for t in b.txs],
                            "txs": [t.txid.hex() for t in b.txs]}
                           for b in self.blocks[bf:bf + bl]],
                "utxos": [u.to_json() for u in _ul[uf:uf + ul]],
                "page": {"blocks": {"total": nb, "from": bf, "count": bl},
                         "utxos": {"total": len(_ul), "from": uf, "count": ul}},
                "account_balances": {k: sum(int(u.amount) for u in _ul
                                            if recipient_to_json(u.addr) == k)
                                     for k in {recipient_to_json(u.addr) for u in _ul}},
                "imported": self.imported,
                "pending": self.pending_y_heights(),
                "submitted_height": int(self.submitted_height),
                "storage": self.store.stats(),
                "txid_index": len(self.txid_index),
            }

    def get_tx_json(self, txid_hex: str):
        for b in self.blocks:
            for i, t in enumerate(b.txs):
                if t.txid.hex() == txid_hex:
                    path, sides = tx_path_sparse(b.leaves(), i)
                    return {"header": b.header(), "tx": t.to_json(),
                            "spv": {"path": path, "sides": sides, "index": i,
                                    "txroot": b.txroot, "leaf": txid_hex}}
        return None

    def get_header_chain(self, upto: int):
        return [b.header() for b in self.blocks[:upto + 1]]

    def _uniq_tree(self):
        from model import (slot_of as _slot_of, auth_slot as _auth_slot,
                           xout_slot as _xout_slot)
        leaves = {}
        def _put(sl, kk, what):
            if sl in leaves and leaves[sl] != kk:
                raise ChainError(
                    f"{what} key slot collision: slot {sl} (keys {leaves[sl]} and {kk})"
                    f"-- the chain side did not retry properly, so the circuit cannot prove either",
                    code="UNIQ_COLLISION")
            leaves[sl] = kk
        for k in self.xout_seen:
            kk = fq_bytes(k)
            _put(_xout_slot(kk, SXA.KDEPTH), kk, "xout")
        for k, src in self.xin_seen.items():
            kk = fq_bytes(k)
            _put(_slot_of(kk, src, SXA.KDEPTH), kk, "xin")
        for k in self.auth_seen:
            kk = fq_bytes(k)
            _put(_auth_slot(int(kk), SXA.KDEPTH), kk, "auth")
        return SXA.build_tree_sparse(leaves, SXA.KDEPTH)

    def _xout_tree(self):
        return self._uniq_tree()

    def _xin_tree(self):
        return self._uniq_tree()

    def _tx_xout_keys(self, tx: Transaction) -> list:
        return [xout_key(tx.txid, o.dst) for o in tx.outputs
                if o.dst and o.dst != self.chain_id]

    def _xout_slot_conflicts(self, keys, ignore=None) -> list:
        from model import xout_slot
        ignore = set(ignore or [])
        occupied = (self.xout_seen | self.xout_pending) - ignore
        occ_slots = {xout_slot(fq_bytes(k), SXA.KDEPTH): k for k in occupied}
        out, by_slot, seen = [], {}, set()
        for k in keys:
            if k in ignore or k in seen:
                continue
            seen.add(k)
            sl = xout_slot(fq_bytes(k), SXA.KDEPTH)
            if sl in occ_slots:
                out.append((sl, k, "occupied", occ_slots[sl]))
            elif sl in by_slot:
                out.append((sl, k, "self", by_slot[sl]))
            else:
                by_slot[sl] = k
        return out

    def assert_xout_slots_free(self, keys, ignore=None):
        _conf = self._xout_slot_conflicts(keys, ignore)
        if not _conf:
            return
        sl, k, kind, other = _conf[0]
        _kx, _ox = _hx(k), _hx(other)
        if kind == "self":
            raise ChainError(
                f"cross-chain output slot collision: two different keys land on slot {sl} in the same batch"
                f" ({_kx} vs {_ox}) -- the circuit gated_insert can only insert one,"
                f"this block cannot be proven", code="XOUT_SLOT_COLLISION")
        raise ChainError(
            f"cross-chain output slot collision: slot {sl} (key {_kx}) is already taken by {_ox} --"
            f"circuit gated_insert is equally unsatisfiable; change dst or retry",
            code="XOUT_SLOT_COLLISION")

    def grind_xout(self, build, ts0=None, max_tries=None, finalize=None):
        import time as _time
        if max_tries is None:
            try:
                max_tries = int(self.params.get("xout_grind_max", 64))
            except (TypeError, ValueError):
                max_tries = 64
        max_tries = min(max(max_tries, 1), 4096)
        _ts = int(ts0 if ts0 is not None else _time.time() * 1000)
        _last = None
        for _i in range(1, max_tries + 1):
            tx = build(_ts)
            _keys = self._tx_xout_keys(tx)
            if not _keys:
                if finalize is not None:
                    finalize(tx)
                return tx, 1
            _conf = self._xout_slot_conflicts(_keys)
            if not _conf:
                if finalize is not None:
                    finalize(tx)
                return tx, _i
            _last = _conf[0]
            _ts += 1
        sl, k, kind, other = _last
        _kx, _ox = _hx(k), _hx(other)
        raise ChainError(
            f"cross-chain output slot collided {max_tries} times in a row (last slot {sl}, "
            f"{'another key in the same batch ' + _ox if kind == 'self' else 'already taken by ' + _ox})"
            f"-- raise params.xout_grind_max, or change the destination chain/payee/amount",
            code="XOUT_GRIND_EXHAUSTED")

    def _xin_src(self, i):
        _s = getattr(i, "src_chain", "") or ""
        return _s if _s and _s != self.chain_id else None

    def _tx_xin_pairs(self, tx: Transaction) -> list:
        out = []
        for i in tx.inputs:
            _s = self._xin_src(i)
            if _s:
                out.append((xin_key(i.ref_txid, self.chain_id), _s))
        return out

    def _tx_xin_keys(self, tx: Transaction) -> list:
        return [k for k, _s in self._tx_xin_pairs(tx)]

    def _tx_auth_leaves(self, tx: Transaction) -> list:
        if not tx.auth or (tx.inputs and tx.outputs):
            return []
        if not (tx.auth.get("payload") or {}):
            return []
        return [auth_hash_of(tx.auth)]

    def _decl_nonce_used(self, addr, nonce) -> bool:
        if _decl_key(addr, nonce) in self.used_decl_nonce:
            return True
        if _decl_key_legacy(addr, nonce) in self.used_decl_nonce:
            return True
        _nh = (bytes(nonce).hex() if isinstance(nonce, (bytes, bytearray))
               else str(nonce))
        return _nh in self.used_decl_nonce

    def _prune_decl_nonces(self, hh: int = None) -> int:
        if not self.used_decl_nonce:
            return 0
        _now = int(self.now_ms())
        _n = len(self.used_decl_nonce)
        self.used_decl_nonce = {k: v for k, v in self.used_decl_nonce.items()
                                if int(v) > _now}
        return _n - len(self.used_decl_nonce)

    def _offline_due_ms(self, d) -> int:
        _rule = self.offline_rule(str(d.get("from_id") or ""))
        _n = int(_rule["n_ms"]) if _rule else int(self.offline_cycle_ms())
        return int(d.get("b_ts") or d.get("ts") or 0) + _n

    def _drop_expired_auths(self) -> int:
        h = len(self.blocks)
        keep, dropped = [], []
        for t in self.mempool:
            a = getattr(t, "auth", None)
            if a and (a.get("payload") or {}).get("expiry_height") is not None:
                try:
                    _exp = int(a["payload"]["expiry_height"])
                except (TypeError, ValueError):
                    _exp = 0
                if not (h < _exp):
                    dropped.append((t, _exp))
                    continue
            keep.append(t)
        if dropped:
            self.mempool = keep
            if self.mempool_since is not None and not keep:
                self.mempool_since = None
            for _t, _exp in dropped:
                for _lf in self._tx_auth_leaves(_t):
                    self.used_auth_leaves.discard(_lf)
                for _k in self._tx_xout_keys(_t):
                    self.xout_pending.discard(_k)
                for _k in self._tx_xin_keys(_t):
                    self.xin_pending.discard(_k)
                self.log(
                    f"[{self.chain_id}] dropping expired-authorization tx "
                    f"{_t.txid.hex()[:12]}... (expiry_height={_exp} <= next block height {h})"
                    f"-- it expired in the anchor gate while waiting for y; packing it would never prove;"
                    f"please re-run /authorize")
        return len(dropped)

    def _drop_expired_decls(self) -> int:
        _now = self.now_ms()
        keep, dropped = [], []
        for t in self.mempool:
            _due = None
            for i in t.inputs:
                d = getattr(i, "decl", None)
                if d is None or not d.get("offline"):
                    continue
                _due = self._offline_due_ms(d)
                break
            if _due is not None and _now >= _due:
                dropped.append((t, _due))
                continue
            keep.append(t)
        if not dropped:
            return 0
        self.mempool = keep
        if self.mempool_since is not None and not keep:
            self.mempool_since = None
        for _t, _due in dropped:
            for k in self._tx_xout_keys(_t):
                self.xout_pending.discard(k)
            for k in self._tx_xin_keys(_t):
                self.xin_pending.discard(k)
            self.log(
                f"[{self.chain_id}] dropping expired offline ticket {_t.txid.hex()[:12]}..."
                f" (now {_now} >= bts+N {_due}): packing it would only waste a block slot;"
                f"ask the payer to sign a fresh ticket")
        return len(dropped)

    def validate_tx(self, tx: Transaction, allow_self_split: bool = False):
        self._v_tx_basics(tx)
        reserved = {i.key for t in self.mempool for i in t.inputs}
        for i in tx.inputs:
            self._v_input_auth(tx, i, self._v_input_utxo(tx, i, reserved))
        self._v_declared_or_bare(tx, allow_self_split)
        has_cco = self._v_cross_legs(tx)
        self._check_shape_and_conservation(tx, has_cco)
        return True

    def _v_tx_basics(self, tx: Transaction):
        if tx.chain_id != self.chain_id:
            raise ChainError(
                f"tx chain={tx.chain_id!r} does not match this chain {self.chain_id}")
        if len({i.key for i in tx.inputs}) != len(tx.inputs):
            _cnt = {}
            for _i in tx.inputs:
                _cnt[_i.key] = _cnt.get(_i.key, 0) + 1
            _dup = [f"{k[2]}:{k[1].hex()[:12]}...(×{n})"
                    for k, n in _cnt.items() if n > 1]
            raise ChainError(
                f"duplicate inputs in one tx: {', '.join(_dup[:2])}"
                "-- the same UTXO cannot be spent twice in one tx",
                code="DUP_INPUT")

    def _v_input_utxo(self, tx: Transaction, i, reserved: set):
        key = i.key
        _imp = self._xin_src(i)
        if _imp:
            k = xin_key(i.ref_txid, self.chain_id)
            if k in self.xin_seen or k in self.xin_pending:
                raise ChainError("duplicate cross-chain address: cross-chain input address "
                                 f"[{i.ref_txid.hex()[:12]}][{i.index}][{_imp}]"
                                 " is already consumed (the same cross-chain output cannot be consumed twice)")
        if key in self.spent:
            raise ChainError(f"double spend: {key} is already spent", code="UTXO_SPENT")
        if key in reserved:
            raise ChainError(f"double spend inside the mempool: {key} is reserved by another pending tx",
                             code="MEMPOOL_CONFLICT")
        u = self.utxos.get(key)
        if u is None:
            raise ChainError(f"UTXO does not exist: {key}", code="UTXO_NOT_FOUND")
        if u.dst != self.chain_id:
            raise ChainError(f"this output does not belong to this chain (dst={u.dst}) and cannot be spent")
        _ohl = recipient_to_json(u.addr)
        _oreg = self.offline_rule(_ohl)
        if _oreg is not None:
            _dt = i.decl or {}
            if _dt.get("offline"):
                if self._offline_due(_oreg, "sweep"):
                    raise ChainError(
                        f"offline account passed its sweep deadline: {_ohl} (expired "
                        f"{_oreg.get('time_ymd') or _oreg.get('expiry_height')}"
                        f" + buffer N) -- its tickets are void and the balance has been/will be swept back to "
                        f"{_oreg['main']}; to renew, move to the next period's address",
                        code="OFFLINE_ACCT_EXPIRED", http_status=409)
            elif i.decl is None and not i.permit:
                if not self._offline_acct_self_spend(tx, _ohl):
                    raise ChainError(
                        f"funds in the offline-only account {_ohl} can only leave via offline tickets;"
                        f"bare inputs are only allowed for consolidation that returns the balance to this account",
                        code="OFFLINE_ONLY", http_status=403)
            elif getattr(i, "auth", "secp") == "bls":
                if not self._offline_acct_renew_ok(tx, _ohl):
                    raise ChainError(
                        f"invalid renewal for the offline-only account {_ohl}: it may only move to an address with the same "
                        f"userId, the same N, and a strictly later period advanced by whole periods,"
                        f"and the user must submit it online with a BLS signature before this period's rollback deadline",
                        code="OFFLINE_RENEW_BAD", http_status=403)
            elif not self._offline_acct_sweep_ok(tx, _ohl):
                raise ChainError(
                    f"the offline-only account {_ohl} cannot transfer out online (one-way valve):"
                    f"only offline tickets; after "
                    f"{_oreg.get('time_ymd') or _oreg.get('expiry_height')} "
                    f"+ buffer N the balance is swept back to {_oreg['main']} automatically",
                    code="OFFLINE_ONLY", http_status=403)
        return u

    def _v_input_auth(self, tx: Transaction, i, u):
        _owner_pk = None
        if i.decl is not None:
            self._v_decl_input(tx, i, u)
        elif i.permit and getattr(i, "auth", "secp") == "bls":
            _ih = recipient_to_json(u.addr)
            _ireg = self.offline_rule(_ih)
            if (_ireg is None
                    or self._offline_acct_renew_target(tx, _ih, _ireg) is None
                    or not self._offline_acct_renew_ok(tx, _ih)):
                raise ChainError(
                    "a BLS whole-tx signature is only allowed for offline-pool renewal (address change)",
                    code="BAD_AUTH_KIND", http_status=403)
            if not i.verify_full_bls(self.bls_pub, _ih, tx):
                raise ChainError(
                    "renewal BLS signature failed to verify (d(address) does not match txid||H(remark))",
                    code="BAD_SIGNATURE", http_status=403)
        elif i.permit:
            _owner_pk = self._owner_pubkey(u)
            if not i.verify(_owner_pk, tx):
                raise ChainError("user signature failed to verify (does not match the UTXO owner / the whole tx)",
                                 code="BAD_SIGNATURE")


    def _v_decl_input(self, tx: Transaction, i, u):
        d = i.decl
        d = i.decl
        _amt = int(d["amount"])
        if not (0 < _amt <= int(u.amount)):
            raise ChainError(
                f"invalid declared amount: {_amt} (input {u.amount}; requires 0 < amount <= input)",
                code="DECLARE_AMOUNT")
        if (d.get("offline") and self.offline_max_amount > 0
                and _amt > self.offline_max_amount):
            raise ChainError(
                f"offline single-tx amount over limit: {_amt} > {self.offline_max_amount}"
                f" (params.offline_max_amount; use an online ticket for large amounts)",
                code="DECL_AMOUNT_CAP", http_status=403)
        classify_recipient(d["addr"])
        _owner_pk = self._owner_pubkey(u)
        if d.get("offline"):
            _ts_ms = int(d.get("b_ts") or 0)
            if _ts_ms > self.now_ms() + DECL_TS_SKEW_MS:
                raise ChainError(
                    f"ticket bts is ahead of now: {_ts_ms} > "
                    f"{self.now_ms() + DECL_TS_SKEW_MS}",
                    code="DECL_TS", http_status=400)
            _due = self._offline_due_ms(d)
            if self.now_ms() >= _due:
                raise ChainError(
                    f"ticket expired: now {self.now_ms()} >= bts + N "
                    f"{_due} (N comes from the issuer address)", code="DECL_EXPIRED")
        if not i.permit:
            raise ChainError(
                "declarative input is missing a signature: a declaration is the spend authorization and must be signed by the UTXO owner;"
                "for crediting (balance accumulation) use a bare input with permit:null",
                code="PERMIT_MISSING")
        self._v_decl_signature(tx, i, u, d)
        self._v_decl_anti_replay(d)
        if str(d.get("remark") or "") != str(tx.remark or ""):
            raise ChainError(
                f"tx remark does not match the declaration: {str(tx.remark or '')[:24]!r} != "
                f"{str(d.get('remark') or '')[:24]!r} (the declaration signature covers remark)",
                code="REMARK_MISMATCH")

    def _v_decl_signature(self, tx: Transaction, i, u, d):
        if d.get("offline"):
            from identity_bls import key_id_deadline_ms, split_key_id
            _fid = str(d.get("from_id") or "")
            _handle = recipient_to_json(u.addr)
            if not _fid:
                raise ChainError(
                    "offline ticket is missing from_id: offline tickets are verified with a BLS identity key and"
                    "must name the signer (userId / account handle)", code="DECL_IDENTITY")
            _subj, _ymd, _kerr = split_key_id(_fid)
            if _kerr:
                raise ChainError(f"invalid offline ticket from_id: {_kerr}",
                                 code="DECL_KEY_FMT", http_status=400)
            _pf = parse_offline_addr(_fid)
            if _ymd is None and _pf is None:
                raise ChainError(
                    "offline ticket from_id must be an offline address (form bob~20270204~90,"
                    "the old format bob~20270204~90 is still accepted),"
                    "or a subject with an expiry suffix (form bob-20271231):"
                    "an identity key with no term and no period number can sign tickets forever once leaked",
                    code="DECL_KEY_FMT", http_status=400)
            if not self._subject_in_lineage(_handle, _subj):
                raise ChainError(
                    f"offline ticket from_id subject does not match the UTXO owner: {_subj!r} != "
                    f"{_handle!r} (you cannot sign for others; only the **same account's"
                    f"successive offline pools** may carry old tickets, and the date suffix is not part of the subject)",
                    code="DECL_IDENTITY", http_status=403)
            _pk_reg = self.offline_rule(_subj)
            if _pk_reg is not None and _fid != _pk_reg["key_id"]:
                raise ChainError(
                    f"offline ticket was not signed with the current period key: {_fid!r} != "
                    f"{_pk_reg['key_id']!r} (the offline address is the key: renewing means a new address"
                    f"{_pk_reg['key_id']!r} and a new key; an old period's address can only redeem old tickets)",
                    code="DECL_KEY_STALE", http_status=403)
            if _pf is not None:
                _rule = self.offline_rule(_fid)
                if _rule is not None and int(d.get("b_ts") or 0) \
                        >= int(_rule["expiry_ms"]):
                    raise ChainError(
                        f"ticket ts is later than the issuer address expiry:"
                        f"{int(d.get('b_ts') or d['ts'])} >= "
                        f"{_rule['expiry_ms']}({_fid})——"
                        f"an expired address cannot issue new offline tickets",
                        code="DECL_KEY_EXPIRED", http_status=409)
            if _ymd is not None:
                try:
                    _end_ms = key_id_deadline_ms(_fid)[1]
                except ValueError as _e:
                    raise ChainError(f"invalid offline ticket from_id: {_e}",
                                     code="DECL_KEY_FMT", http_status=400)
            else:
                _end_ms = None
            _now_ms = int(time.time() * 1000)
            if _end_ms is not None and _now_ms >= _end_ms:
                raise ChainError(
                    f"identity key expired: {_fid} (expiry {_ymd},"
                    f"void from 00:00 UTC the next day)", code="DECL_KEY_EXPIRED",
                    http_status=409)
            if not d.get("b_sig"):
                _ts_ms = int(d.get("b_ts") or d.get("ts") or 0)
                if not (_now_ms - DECL_TS_MAX_AGE_MS <= _ts_ms
                        <= _now_ms + DECL_TS_SKEW_MS):
                    raise ChainError(
                        f"declaration ts is outside the allowed window: {_ts_ms} (chain time {_now_ms};"
                        f"allowed -{DECL_TS_MAX_AGE_MS // 86400000} days to +"
                        f"{DECL_TS_SKEW_MS // 60000} minutes)",
                        code="DECL_TS", http_status=400)
                if _end_ms is not None and _ts_ms >= _end_ms:
                    raise ChainError(
                        f"declaration ts is later than the key expiry: ts={_ts_ms} >= "
                        f"end of {_ymd} 24:00 UTC (re-sign with the next period's key)",
                        code="DECL_KEY_EXPIRED", http_status=409)
            if self.bls_pub is None:
                raise ChainError(
                    "BLS is not enabled on this node (blspy missing), cannot verify offline tickets;"
                    "online tickets are unaffected", code="BLS_UNAVAILABLE",
                    http_status=503)
            _nc0 = d.get("nonce") or b""
            if len(_nc0) != 16:
                raise ChainError(
                    f"offline ticket nonce must be 16 bytes (bts6||rand10), "
                    f"got {len(_nc0)}B", code="DECL_SEQ")
            _bsig = d.get("b_sig") or b""
            if not _bsig:
                if self.offline_require_b_sig:
                    raise ChainError(
                        "offline ticket is missing B's quote signature (b_sig): b_sig covers "
                        "to/amount/expiry/nonce/bts; without it A could pick its own number or change"
                        "the payee to grab a number; for legacy single-signature tickets set explicitly in params "
                        "offline_require_b_sig=false",
                        code="DECL_QUOTE_MISSING", http_status=400)
            else:
                _bid = str(d.get("b_id") or "")
                if not _bid:
                    raise ChainError(
                        "two-way ticket is missing b_id: B's signer identity (subject-YYYYMMDD)"
                        "is required to verify σ_B", code="DECL_IDENTITY",
                        http_status=403)
                _bsub, _bymd, _berr = split_key_id(_bid)
                if _berr:
                    raise ChainError(f"invalid two-way ticket b_id: {_berr}",
                                     code="DECL_KEY_FMT", http_status=400)
                if _bymd is None:
                    raise ChainError(
                        "two-way ticket b_id must carry an expiry suffix (form bob-20271231)",
                        code="DECL_KEY_FMT", http_status=400)
                _handle_to = recipient_to_json(d["addr"])
                if len(_handle_to) == 130:
                    _same_b = _bsub.lower() == _handle_to.lower()
                else:
                    _same_b = _bsub == _handle_to
                if not _same_b:
                    raise ChainError(
                        f"B's quote signature subject does not match the payee: {_bsub!r} != "
                        f"{_handle_to!r} (σ_B must be signed by the payee personally)",
                        code="DECL_IDENTITY", http_status=403)
                try:
                    _bend_ms = key_id_deadline_ms(_bid)[1]
                except ValueError as _e:
                    raise ChainError(f"invalid two-way ticket b_id: {_e}",
                                     code="DECL_KEY_FMT", http_status=400)
                if _now_ms >= _bend_ms:
                    raise ChainError(
                        f"B's identity key expired: {_bid} (expiry {_bymd})",
                        code="DECL_KEY_EXPIRED", http_status=409)
                try:
                    _bts0, _rand0 = ticket_nonce_parts(_nc0)
                except ValueError as _e:
                    raise ChainError(f"invalid offline ticket nonce: {_e}",
                                     code="DECL_SEQ")
                if int(d.get("b_ts") or 0) != _bts0:
                    raise ChainError(
                        f"quote b_ts does not match the issue time inside the nonce:"
                        f"{int(d.get('b_ts') or 0)} != {_bts0}",
                        code="DECL_SEQ", http_status=400)
                if _bts0 >= _bend_ms:
                    raise ChainError(
                        f"quote issue time is later than B's key expiry: bts={_bts0} >= "
                        f"end of {_bymd} 24:00 UTC", code="DECL_KEY_EXPIRED",
                        http_status=409)
                if not self._verify_quote(i):
                    raise ChainError(
                        "B's quote signature failed to verify (σ_B covers chain/to/amount/"
                        "expiry/nonce/bts; changing any of them makes it fail)",
                        code="DECL_QUOTE", http_status=403)
            if not self._verify_bls(i):
                raise ChainError(
                    "offline ticket signature failed to verify (BLS12-381, covers chain/from_id/ts/to/"
                    "amount/expiry/flags/remark)", code="BAD_PERMIT")
        else:
            raise ChainError(
                "declared signatures are not allowed online: sign the whole transaction online"
                "(txid||H(remark)); declarations are only for offline tickets",
                code="DECL_ONLINE_FORBIDDEN", http_status=400)

    def _v_decl_anti_replay(self, d):
        if d.get("offline"):
            _nc = d.get("nonce") or b""
            if len(_nc) != 16:
                raise ChainError(
                    f"offline ticket nonce must be 16 bytes (bts6||rand10), "
                    f"got {len(_nc)}B", code="DECL_SEQ")
            try:
                _bts, _rand = ticket_nonce_parts(_nc)
            except ValueError as _e:
                raise ChainError(
                    f"invalid offline ticket nonce: {_e}", code="DECL_SEQ")
            _nk = _decl_key(d["addr"], _nc)
            if self._decl_nonce_used(d["addr"], _nc):
                raise ChainError(
                    f"offline ticket already redeemed ({recipient_to_json(d['addr'])[:12]}... "
                    f"bts={_bts} rand={_rand:#x}): the same number for the same payee"
                    f"can only be used once", code="DECL_REPLAY", http_status=409)
            for _t in self.mempool:
                for _i in _t.inputs:
                    _d0 = getattr(_i, "decl", None)
                    if (_d0 and _d0.get("offline")
                            and _decl_key(_d0.get("addr"), _d0["nonce"]) == _nk):
                        raise ChainError(
                            f"offline ticket is reserved by another pending tx"
                            f"({recipient_to_json(d['addr'])[:12]}… "
                            f"rand={_rand:#x}): the same ticket cannot be redeemed twice at once",
                            code="DECL_REPLAY", http_status=409)
        elif d.get("nonce"):
            raise ChainError(
                "an online declaration must not carry a nonce (its anchor is ref/txid);"
                "set offline=true to sign an offline ticket", code="DECL_SEQ")
    def _v_declared_or_bare(self, tx: Transaction, allow_self_split: bool):
        _declared = [i for i in tx.inputs if i.decl is not None]
        _legacy = [i for i in tx.inputs if i.decl is None and i.permit]
        _bare = [i for i in tx.inputs if i.decl is None and not i.permit]
        if _declared and len(_declared) > 1:
            raise ChainError(
                f"a transaction accepts at most 1 declaration (got {len(_declared)}): "
                f"the payee needs no declaration; the balance is accumulated from bare inputs", code="MULTI_DECLARE")
        if _legacy and _declared:
            raise ChainError(
                "a transaction must not carry both a whole-tx signature and a declaration (the two authorization schemes cannot be mixed)",
                code="MIXED_PERMIT")
        if _legacy and not _declared and not _bare:
            if (len(tx.inputs) == 1 and len(tx.outputs) == 1
                    and not self._xin_src(tx.inputs[0])
                    and tx.outputs[0].dst == self.chain_id):
                _u0 = self.utxos.get(tx.inputs[0].key)
                if (_u0 is not None
                        and bytes(tx.outputs[0].addr) == bytes(_u0.addr)
                        and int(tx.outputs[0].amount) == int(_u0.amount)):
                    raise ChainError(
                        "UTXO identity refresh is forbidden (1_in/1_out, same account, same amount): it just moves the same"
                        "coin to a new txid with no business purpose, while burning a slot and scattering on-chain linkage;"
                        "an address may hold only one UTXO and must not self-split (out[0] must not be"
                        "the sender itself); for multiple coins (e.g. cross-chain imports) use bare-input consolidation",
                        code="IDENTITY_REFRESH")
        _has_cco = any(o.dst and o.dst != self.chain_id for o in tx.outputs)
        if _has_cco and (_declared or _bare):
            raise ChainError(
                "declarative/crediting transactions do not support cross-chain outputs (a declaration only describes on-chain destinations;"
                "use a 1in/1out CCO to export)", code="DECL_CROSS")

        if (_declared or _legacy) and not _has_cco and not tx.auth:
            self._v_fixed_template(tx, allow_self_split, _declared, _legacy, _bare)
        elif _bare and not _has_cco:
            self._v_bare_only(tx, _bare, allow_self_split)

    def _v_fixed_template(self, tx: Transaction, allow_self_split: bool,
                          declared: list, legacy: list, bare: list):
        if len(tx.inputs) > 2:
            raise ChainError(
                f"too many inputs for the fixed shape: at most 2 (recipient + sender), "
                f"got {len(tx.inputs)}", code="SHAPE_INPUTS")
        _si = (declared or legacy)[0]
        _su = self.utxos.get(_si.key)
        if _su is None:
            raise ChainError("the signed input's UTXO is missing or already spent",
                             code="UTXO_NOT_FOUND", http_status=409)
        _sender = bytes(_su.addr)
        if tx.inputs[0] is not _si:
            raise ChainError(
                "wrong input order: the first one (slot 0) must be the **sender's** signed input;"
                "the recipient's bare input (permit:null) may only come after it (slot 1)",
                code="SHAPE_INPUT_ORDER")
        for _ix in tx.inputs[1:]:
            if _ix.decl is not None or _ix.permit:
                raise ChainError(
                    "slot 1 can only be the recipient's bare input (permit:null):"
                    "a transfer is signed by the sender only", code="SHAPE_BARE_ONLY")
        if len(tx.outputs) not in (1, 2):
            raise ChainError(
                f"wrong output count: only recipient (1) or recipient+change (2), "
                f"got {len(tx.outputs)}", code="SHAPE_OUTPUTS")
        _out_r = tx.outputs[0]
        if bytes(_out_r.addr) == _sender:
            _cci_self = (len(tx.inputs) == 1
                         and len(tx.outputs) == 1
                         and bool(self._xin_src(tx.inputs[0]))
                         and tx.outputs[0].dst == self.chain_id
                         and int(tx.outputs[0].amount) > 0)
            _self_split = (allow_self_split
                           and not tx.inputs[0].permit
                           and len(tx.inputs) == 1
                           and len(tx.outputs) == 2
                           and bytes(tx.outputs[1].addr) == _sender
                           and tx.outputs[0].dst == self.chain_id
                           and tx.outputs[1].dst == self.chain_id
                           and int(tx.outputs[0].amount) > 0
                           and int(tx.outputs[1].amount) > 0)
            if not (_self_split or _cci_self):
                raise ChainError(
                    "out[0] (the recipient) must not be the sender (no transfer is needed to yourself;"
                    "move balances with bare inputs/consolidation). The only exception is the **CCO pre-split**"
                    "1in/2out self-split, which must be submitted as a pair with that cross-chain output",
                    code="SELF_DECLARE")
        _bare_sum = 0
        for _ix in bare:
            _bu = self.utxos[_ix.key]
            if bytes(_bu.addr) != bytes(_out_r.addr):
                raise ChainError(
                    f"input is not bound by address: the bare input (in[1]) belongs to "
                    f"{recipient_to_json(_bu.addr)[:16]}..., but out[0] belongs to "
                    f"{recipient_to_json(bytes(_out_r.addr))[:16]}…"
                    f" (in[1].addr must equal out[0].addr)", code="BARE_NOT_RECIPIENT")
            _bare_sum += int(_bu.amount)
        _change = 0
        if len(tx.outputs) == 2:
            if bytes(tx.outputs[1].addr) != _sender:
                raise ChainError(
                    f"the change output must return to the sender: out[1] belongs to "
                    f"{recipient_to_json(bytes(tx.outputs[1].addr))[:16]}... != "
                    f"{recipient_to_json(_sender)[:16]}…",
                    code="CHANGE_NOT_SENDER")
            _change = int(tx.outputs[1].amount)
            if _change <= 0:
                raise ChainError(
                    "do not create out[1] when the change is 0 (a 0-amount UTXO is meaningless)",
                    code="CHANGE_ZERO")
        _sent = int(_su.amount) - _change
        if _sent <= 0:
            raise ChainError("send amount must be > 0 (change cannot absorb all inputs)",
                             code="BAD_AMOUNT")
        if declared:
            _to = bytes(_si.decl["addr"])
            for _ix in bare:
                if bytes(self.utxos[_ix.key].addr) != _to:
                    raise ChainError(
                        "an offline payee must be consistent in three places: the declared to, the owner of in[1], and"
                        "the address of out[0] (at issue time there is no tx data, so to is the only source)",
                        code="DECL_TO_MISMATCH")
            if _to != bytes(_out_r.addr):
                raise ChainError(
                    f"out[0] must equal the declared to: declaration "
                    f"{recipient_to_json(_to)[:16]}... != output "
                    f"{recipient_to_json(bytes(_out_r.addr))[:16]}…",
                    code="DECL_OUTPUT_MISMATCH")
            if _sent != int(_si.decl["amount"]):
                raise ChainError(
                    f"send amount does not match the declaration: {_sent} != "
                    f"{int(_si.decl['amount'])} (change {_change})",
                    code="DECL_AMOUNT")
        _exp_r = _sent + _bare_sum
        if int(_out_r.amount) != _exp_r:
            raise ChainError(
                f"out[0] amount is wrong: {int(_out_r.amount)} != send amount {_sent}"
                f" + credited {_bare_sum}", code="DECL_OUTPUT_MISMATCH")
        _spent_keys = {x.key for x in tx.inputs}
        _spent_keys |= {i.key for t in self.mempool for i in t.inputs}
        _r_have = [u for u in self.utxos.values()
                   if bytes(u.addr) == bytes(_out_r.addr)
                   and self._is_local(u) and u.key() not in _spent_keys]
        _is_cci_land = any(self._xin_src(_ix0) for _ix0 in tx.inputs)
        if _r_have and not _is_cci_land:
            raise ChainError(
                f"the recipient already holds a UTXO on this chain ({_r_have[0].txid.hex()[:16]}...)"
                f"but it was not merged into this tx: an address may hold only one UTXO,"
                f"include it as in[0]", code="MUST_CREDIT_RECIPIENT")

    def _v_bare_only(self, tx: Transaction, bare: list, allow_self_split: bool):
        _owners = {bytes(self.utxos[i3.key].addr) for i3 in bare}
        if len(_owners) != 1:
            raise ChainError(
                "without a declaration (consolidation) all bare inputs must belong to the same account",
                code="BARE_MIXED_OWNER")
        _sp_ok = (allow_self_split
                  and len(bare) == 1
                  and len(tx.outputs) == 2
                  and all(bytes(o.addr) in _owners
                          and o.dst == self.chain_id for o in tx.outputs)
                  and sum(int(o.amount) for o in tx.outputs)
                  == int(self.utxos[bare[0].key].amount))
        if not _sp_ok:
            if (len(bare) < 2
                    and not any(self._xin_src(i5) for i5 in bare)):
                raise ChainError(
                    "without a declaration at least 2 bare inputs are required (consolidate 2->1): a single local bare input is just"
                    "a pointless balance move (the UTXO identity changes, a slot is wasted, and the balance does not move);"
                    "a single cross-chain bare input is a signature-free CCI landing and is exempt;"
                    "for the CCO pre-split 1in/2out self-split use the paired entry point",
                    code="BARE_SINGLE")
            _exp = [(_owners.pop(),
                     sum(int(self.utxos[i4.key].amount) for i4 in bare))]
            _act = [(bytes(o.addr), int(o.amount)) for o in tx.outputs]
            if _act != _exp:
                def _fmt(xs):
                    return [(recipient_to_json(q)[:10] + "…", v) for q, v in xs]
                raise ChainError(
                    f"tx shape mismatch: expected out={_fmt(_exp)}, "
                    f"got out={_fmt(_act)}", code="DECL_OUTPUT_MISMATCH")

    def _v_cross_legs(self, tx: Transaction) -> bool:
        has_cco = self._check_out_cross_keys(tx)

        has_in, has_out = len(tx.inputs) > 0, len(tx.outputs) > 0
        if has_cco and len(tx.inputs) != SXA.K_IN:
            raise ChainError(
                f"a cross-chain output (CCO) must be funded by exactly {SXA.K_IN} in-chain inputs of equal amount"
                f" (issuance must not mint directly onto another chain; got {len(tx.inputs)}_in)",
                code="CCO_NO_INPUT")
        if not has_out and any(self._xin_src(i) for i in tx.inputs):
            raise ChainError(
                "a cross-chain input (CCI) must land exactly 1 output on this chain (do not recycle the imported UTXO"
                "in one step): first spend it into an in-chain UTXO, then burn", code="CCI_NO_OUTPUT")
        return has_cco

    def submit(self, tx: Transaction):
        with self._lock:
            return self._submit(tx)

    def _submit(self, tx: Transaction):
        if self._stuck is not None:
            raise ChainError(
                f"chain halted: proving h{self._stuck['height']} failed permanently (implementation bug), "
                f"a persisted block is final and never rolls back => fix the code and redeploy",
                code="CHAIN_HALTED", http_status=503)
        if not getattr(tx, "chain_id", ""):
            _old = tx.txid
            tx.chain_id = self.chain_id
            tx.txid = tx.compute_txid()
            if tx.txid != _old and any(i.permit for i in tx.inputs):
                raise ChainError(
                    "transaction has signatures but no chain_id: signatures bind the txid, adding the chain would invalidate them."
                    "pass chain_id when constructing the Transaction, then call sign_inputs().",
                    code="BAD_SIGNATURE")
        self._evict_consolidation_conflicts(tx)
        if self.mempool_max and len(self.mempool) >= self.mempool_max:
            raise ChainError(
                f"mempool is full ({self.mempool_max} txs), retry after the chain produces a block",
                code="MEMPOOL_FULL", http_status=503, retryable=True)
        if len(self.mempool) >= MAX_TXS_PER_BLOCK:
            raise ChainError(
                f"mempool reached the hard per-block cap of {MAX_TXS_PER_BLOCK} txs"
                f" (=2^{SXA.TXDEPTH}, the circuit tx_count has only {SXA.TXDEPTH} bits): "
                f"beyond that the block cannot be proven; submit again after the next automatic block",
                code="BLOCK_FULL", http_status=503, retryable=True)
        self.validate_tx(tx)
        self.used_auth_leaves.update(self._tx_auth_leaves(tx))
        self.xout_pending.update(self._tx_xout_keys(tx))
        self.xin_pending.update(self._tx_xin_keys(tx))
        self.mempool.append(tx)
        _paired = None
        try:
            _paired = self._pair_cci_consolidate(tx)
        except Exception as _e:
            self.log(f"[{self.chain_id}] CCI pre-allocation consolidation failed ({_e}), falling back to end-of-block")
        if self.mempool_since is None:
            self.mempool_since = time.time()
        auto_mine_in = None
        if self.block_interval > 0 and self.mempool_since is not None:
            auto_mine_in = round(max(0.0, self.block_interval
                                     - (time.time() - self.mempool_since)), 1)
        _r = {"ok": True, "txid": tx.txid.hex(), "mempool": len(self.mempool),
              "auto_mine_in": auto_mine_in}
        if _paired:
            _r["paired_consolidate"] = _paired
        return _r

    def _y_query_fast(self, path: str, obj: dict, timeout: float = 3.0):
        if self.y_inproc is not None:
            return self.y_inproc(path, obj)
        url = (self.y_url.rstrip("/") + path + "?"
               + "&".join(f"{k}={v}" for k, v in obj.items()))
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode())

    def _auth_spv_of(self, tx, blk=None):
        if not (tx.auth or {}).get("payload"):
            return None
        _k = _auth_key(tx)
        if blk is not None:
            _m = getattr(blk, "auth_spv", None)
            if _m is not None and _k in _m:
                return _m[_k]
        _spv = self.auth_spv.get(_k)
        if _spv:
            return _spv
        if blk is None or not hasattr(blk, "auth_spv"):
            return None
        leaf = fq_to_hex(auth_hash_of(tx.auth)).lower()
        try:
            q = self._y_query_fast("/auth", {"hash": leaf})
        except Exception as _e:
            raise ChainError(f"failed to fetch auth SPV: {str(_e)[:80]}",
                             code="AUTH_SPV_UNAVAIL", http_status=503)
        if not (isinstance(q, dict) and q.get("exists")):
            raise ChainError(
                "authorization is not on the y chain yet (status=%s) => cannot prove for now"
                % (q.get("status") if isinstance(q, dict) else "?"),
                code="AUTH_NOT_ON_Y", http_status=503)
        _spv = _auth_spv_from_y(q)
        self.auth_spv[_k] = _spv
        return _spv

    def _auth_anchor_gate(self, txs, root_hint=None):
        ready, deferred = [], []
        _roots = set()
        for tx in txs:
            if not (tx.auth or {}).get("payload"):
                ready.append(tx)
                continue
            leaf = fq_to_hex(auth_hash_of(tx.auth)).lower()
            try:
                q = self._y_query_fast("/auth", {"hash": leaf})
            except Exception as _e:
                _cached = (self.auth_spv.get(_auth_key(tx)) or {})
                if _cached.get("ybit_sib"):
                    self.log(f"[{self.chain_id}] auth {leaf[:10]}... failed to fetch SPV"
                             f" ({str(_e)[:60]}), using the cached proof for now")
                    _r = _cached.get("tree_y_root")
                    if root_hint is None or (_r is not None
                                             and int(_r) == slot_hex(root_hint)):
                        _normalize_auth_record(tx)
                        ready.append(tx)
                        if _r is not None:
                            _roots.add(int(_r))
                    else:
                        deferred.append(tx)
                    continue
                self.log(f"[{self.chain_id}] auth {leaf[:10]}... failed to fetch SPV"
                         f" ({str(_e)[:60]}) => not packing for now")
                deferred.append(tx)
                continue
            if not (isinstance(q, dict) and q.get("exists")):
                _st = q.get("status") if isinstance(q, dict) else "?"
                self.log(f"[{self.chain_id}] auth {leaf[:10]}... is not on the y chain yet"
                         f" (status={_st}) => not packing for now (waiting for y to seal)")
                deferred.append(tx)
                continue
            _spv = _auth_spv_from_y(q)
            _r = _spv.get("tree_y_root")
            if root_hint is not None and _r is not None and int(_r) != slot_hex(root_hint):
                self.log(f"[{self.chain_id}] the tree_y root of auth {leaf[:10]}... does not match this block's CCI anchor"
                         f" (y just sealed a block) => not packing for now, realign next round")
                deferred.append(tx)
                continue
            tx.auth["payload"] = (q.get("auth") or {}).get("payload") or tx.auth["payload"]
            self.auth_spv[_auth_key(tx)] = _spv
            tx.auth.pop("spv", None)
            _normalize_auth_record(tx, q.get("y_height"))
            if _r is not None:
                _roots.add(int(_r))
            ready.append(tx)
        if len(_roots) > 1:
            self.log(f"[{self.chain_id}] this block's authorizations reference {len(_roots)} tree_y roots => the whole batch is deferred")
            return [], deferred + ready, None
        return ready, deferred, (_roots.pop() if _roots else None)

    def _cci_anchor_gate(self, txs):
        cci_txs = [tx for tx in txs if any(self._xin_src(i) for i in tx.inputs)]
        if not cci_txs:
            return txs, [], None
        recs = {(str(e.get("src")), str(e.get("ref")), int(e.get("index", -1))): e
                for e in self.imported if "ref" in e}
        cache = {}
        bad = {}
        tx_roots = {}
        for tx in cci_txs:
            _tid = tx.txid.hex()
            _roots = set()
            for i in tx.inputs:
                src = self._xin_src(i)
                if not src:
                    continue
                ref = i.ref_txid.hex()
                rec = recs.get((src, ref, int(i.index)))
                if rec is None or rec.get("spv_height") is None:
                    bad[_tid] = f"{src}/{ref[:12]}:{i.index} has no import record"
                    break
                key = (src, int(rec["spv_height"]))
                if key not in cache:
                    try:
                        q = self._y_query_fast("/inclusion",
                                               {"chain_id": key[0], "height": key[1]})
                    except Exception as e:
                        cache[key] = None
                        bad[_tid] = f"y unreachable ({str(e)[:60]})"
                        break
                    if not (q and q.get("exists")) or not q.get("tree_y_root"):
                        cache[key] = None
                        bad[_tid] = f"source header {key[0]} h{key[1]} is not included in y yet"
                        break
                    cache[key] = q
                if cache[key] is None:
                    bad[_tid] = f"source header {key[0]} h{key[1]} is unavailable"
                    break
                from zkcore.merkle import root_from_path as _rfp
                _hdr = self.src_headers.get((key[0], key[1])) or rec.get("x_header")
                if not _hdr:
                    bad[_tid] = f"source header {key[0]} h{key[1]} has no local copy"
                    break
                try:
                    _l1 = _rfp(elem_of(bytes.fromhex(ref)),
                               [slot_hex(x) for x in rec["tx_sib"]],
                               [int(b) for b in idx_bits(int(rec["tx_index"]),
                                                         SXA.TXDEPTH)])
                    _l1_ok = (_l1 == slot_hex(_hdr["txroot"]))
                except Exception as e:
                    bad[_tid] = (f"import record is incomplete ({type(e).__name__}: "
                                 f"{str(e)[:40]})")
                    break
                if not _l1_ok:
                    bad[_tid] = (f"import record does not match the source block: {ref[:12]}... is not in "
                                 f"the txroot of {key[0]} h{key[1]}")
                    break
                _roots.add(str(cache[key]["tree_y_root"]))
            else:
                tx_roots[_tid] = _roots
        good = [t for t in cci_txs if t.txid.hex() not in bad]
        _all_roots = set().union(*tx_roots.values()) if tx_roots else set()
        if good and len(_all_roots) > 1:
            for t in good:
                bad[t.txid.hex()] = "y sealed another block while fetching the path (got multiple tree_y roots)"
            good = []
        if bad:
            _sig = tuple(sorted(set(bad.values())))
            if _sig != getattr(self, "_cci_gate_sig", None):
                self._cci_gate_sig = _sig
                _more = f" ({len(_sig)} distinct reasons)" if len(_sig) > 1 else ""
                self.log(f"[{self.chain_id}] this block carries no CCI for {len(bad)} txs for now"
                         f" (kept in the mempool for the next round): {_sig[0]}{_more}")
        if not good:
            _cci_ids = {t.txid.hex() for t in cci_txs}
            return ([t for t in txs if t.txid.hex() not in _cci_ids],
                    list(cci_txs), None)
        if getattr(self, "_cci_gate_sig", None) is not None:
            self._cci_gate_sig = None
            self.log(f"[{self.chain_id}] y is available again: resuming packing of {len(good)} CCI txs"
                     f"(tree_y={next(iter(_all_roots))[:16]}...)")
        _bad_ids = set(bad)
        return ([t for t in txs if t.txid.hex() not in _bad_ids],
                [t for t in cci_txs if t.txid.hex() in _bad_ids],
                {"root": next(iter(_all_roots)), "q": dict(cache)})

    def _log_halt_once(self):
        if not getattr(self, "_stuck_halt_logged", False):
            self._stuck_halt_logged = True
            self.log(f"[{self.chain_id}] ⛔ block production stopped: the proof for h{self._stuck['height']}"
                     f"failed permanently (implementation bug). The chain never rolls back; data/ is kept as is,"
                     f"redeploy after fixing the code.")

    def wait_block_window(self, timeout: float | None = None) -> None:
        if self.block_interval <= 0:
            return
        end = time.time() + (timeout if timeout is not None
                             else self.block_interval + 2.0)
        while time.time() < end:
            with self._lock:
                if not self.mempool:
                    return
                since = self.mempool_since
            if since is None:
                return
            left = self.block_interval - (time.time() - since)
            if left <= 0:
                return
            time.sleep(min(left, 0.2))

    def pack_block(self, submit_to_y: bool = False):
        with self._lock:
            if self._stuck is not None:
                self._log_halt_once()
                return None
            if not self.mempool:
                return None
            if self._ledger_incomplete:
                if not getattr(self, "_ledger_warned", False):
                    self._ledger_warned = True
                    self.log(f"[{self.chain_id}] block production paused: missing cross-chain imports leave the ledger incomplete"
                             f" ({self._missing_cci} places); restart once y is reachable to recover")
                return None
            self._drop_expired_auths()
            self._drop_expired_decls()
            if not self.mempool:
                return None
            txs = list(self.mempool)
        ready, _deferred, anchor = self._cci_anchor_gate(txs)
        ready, _auth_deferred, _auth_root = self._auth_anchor_gate(
            ready, root_hint=(anchor or {}).get("root"))
        if anchor is None and _auth_root is not None:
            anchor = {"root": fq_to_hex(int(_auth_root)), "q": {}}
        if _auth_deferred:
            self.log(f"[{self.chain_id}] {len(_auth_deferred)} authorized txs are waiting for y,"
                     f"sending the other {len(ready)} first")
        if not ready:
            with self._lock:
                self.mempool_since = time.time()
            return None
        with self._lock:
            if self._stuck is not None:
                self._log_halt_once()
                return None
            self._repair_broken_pairs()
            ready = self._group_paired_txs(ready)
            ready = self._defer_into_paired(ready)
            ready = self._order_by_inputs(ready)
            ready = self._prioritize(ready)
            _ids = {t.txid.hex() for t in ready}
            cur = [t for t in self.mempool if t.txid.hex() in _ids]
            if not cur:
                return None
            return self._pack_block(cur, anchor)

    def _fill_wit_lookups(self, txs, amount_lookup: dict, addr_lookup: dict) -> list:
        for _tx in txs:
            for _oi, _o in enumerate(_tx.outputs):
                if _o.dst != self.chain_id:
                    continue
                _k = (self.chain_id, _tx.txid, _oi)
                amount_lookup.setdefault(_k, int(_o.amount))
                addr_lookup.setdefault(_k, _o.addr)
        return zkp.missing_amount_keys(txs, amount_lookup)

    @staticmethod
    def _wit_missing_msg(miss, limit: int = 5) -> str:
        _s = ",".join(f"(src={s}, txid={t[:16]}…, index={i})"
                       for (s, t, i) in miss[:limit])
        if len(miss) > limit:
            _s += f" ... {len(miss)} items in total"
        return f"witness amount table is missing {len(miss)} items: {_s}"

    def _pack_block(self, txs, cci_anchor=None):
        _h_now = len(self.blocks)
        _kept, _late = [], []
        for t in txs:
            a = getattr(t, "auth", None)
            if a:
                try:
                    _exp = int((a.get("payload") or {}).get("expiry_height"))
                except (TypeError, ValueError):
                    _exp = None
                if _exp is not None and not (_h_now < _exp):
                    _late.append((t, _exp))
                    continue
            _kept.append(t)
        if _late:
            for _t, _exp in _late:
                self.log(f"[{self.chain_id}] h{_h_now} dropped more expired-authorization txs before packing "
                         f"{_t.txid.hex()[:12]}...(expiry={_exp})")
            txs = _kept
            if not txs:
                return None
        self._assert_block_provable(txs)
        _blk_xout = [k for tx in txs for k in self._tx_xout_keys(tx)]
        self.assert_xout_slots_free(
            _blk_xout, ignore=[k for k in _blk_xout if k in self.xout_pending])
        prev = self.blocks[-1].hash.hex() if self.blocks else ZERO_HEX
        _prev_ts = int(self.blocks[-1].ts) if self.blocks else 0
        blk = Block(self.chain_id, len(self.blocks), txs, prev,
                    ts=max(int(self.now_ms() // 1000), _prev_ts + 1))
        blk.auth_spv = {_auth_key(tx): self.auth_spv[_auth_key(tx)]
                        for tx in txs
                        if (tx.auth or {}).get("payload")
                        and _auth_key(tx) in self.auth_spv}
        utxo_tree_in = self._utxo_tree()
        xout_tree_in = self._xout_tree()
        xin_tree_in = self._xin_tree()
        amount_lookup = {u.key(): u.amount for u in self.utxos.values()}
        addr_lookup = {u.key(): u.addr for u in self.utxos.values()}
        bal_in = self.balance
        next_idx_in = self.next_idx
        cci_dedup = {(self._xin_src(i), i.ref_txid.hex(), i.index)
                     for tx in txs for i in tx.inputs
                     if self._xin_src(i)}
        from tee_verify import snapshot_state
        _snap = self._snapshot_state()
        _tee_snap = snapshot_state(self) if self.tee else None
        _packed_ids = {t.txid.hex() for t in txs}
        self.mempool = [t for t in self.mempool if t.txid.hex() not in _packed_ids]
        for _t in txs:
            for _lf in self._tx_auth_leaves(_t):
                self.used_auth_leaves.discard(_lf)
        self.mempool_since = time.time() if self.mempool else None
        self._reserve_claim_slots(txs)
        try:
            for tx in txs:
                self._execute(tx, blk.ts)
                for k in self._tx_xout_keys(tx):
                    self.xout_pending.discard(k)
                    self.xout_seen.add(k)
                for k, _s in self._tx_xin_pairs(tx):
                    self.xin_pending.discard(k)
                    self.xin_seen[k] = _s
                if tx.auth:
                    self.auth_seen.add(auth_hash_of(tx.auth))
            self._assert_balance_ok()
            _added = self._close_multi_utxo(blk)
            if _added:
                self._assert_block_size(blk)
            self._assert_balance_ok()
        except Exception as _e:
            self._restore_state(_snap)
            self._gen_witness.pop(blk.height, None)
            self.log(f"[{self.chain_id}] h{blk.height} execution failed, block rolled back"
                     f" (mempool restored): {_e}")
            raise
        blk.hash = blk.compute_hash()
        try:
            _miss = self._fill_wit_lookups(blk.txs, amount_lookup, addr_lookup)
            if _miss:
                raise ChainError(self._wit_missing_msg(_miss), code="WIT_LOOKUP")
        except ChainError as _e:
            self._restore_state(_snap)
            self._gen_witness.pop(blk.height, None)
            self.log(f"[{self.chain_id}] h{blk.height} block production aborted (witness table missing items, rolled back): {_e}")
            raise
        _wit = {
            "utxo_tree_in": utxo_tree_in, "xout_tree_in": xout_tree_in,
            "xin_tree_in": xin_tree_in, "amount_lookup": amount_lookup,
            "addr_lookup": addr_lookup, "bal_in": bal_in,
            "next_idx_in": next_idx_in, "cci_dedup": cci_dedup,
            "snapshot": _snap, "tee_snap": _tee_snap,
            "cci_anchor": cci_anchor,
        }
        self._gen_witness[blk.height] = _wit
        try:
            self._persist(blk)
        except Exception as _e:
            self._restore_state(_snap)
            self._gen_witness.pop(blk.height, None)
            try:
                self.store.clear_block_txs(blk.height)
            except Exception as _e2:
                self.log(f"[{self.chain_id}] h{blk.height} failed to clean up half-written tx files: {_e2}")
            self.log(f"[{self.chain_id}] h{blk.height} persist failed, block rolled back: {_e}")
            raise
        self.blocks.append(blk)
        for _t in blk.txs:
            _pp = self._tx_group_of.pop(_t.txid.hex(), None)
            self._tx_group_seq.pop(_t.txid.hex(), None)
            if _pp and _pp not in self._tx_group_of.values():
                self._tx_group_need.pop(_pp, None)
        self._register_cco(blk)
        self._prune_decl_nonces(hh=len(self.blocks))
        return blk

    def _submit_loop(self):
        while True:
            try:
                self._submission_tick()
            except CrossChainNeedY as _e:
                if not getattr(self, "_need_y_logged", False):
                    self._need_y_logged = True
                    self.log(f"[{self.chain_id}] submission of the cross-chain block paused: {_e};"
                             f" it resubmits automatically once y recovers (no proof yet, so nothing is re-proven)")
                time.sleep(min(max(self.submit_interval * 2, 5.0), 10.0))
                continue
            except Exception as _e:
                self._submit_fail += 1
                self.log(f"[{self.chain_id}] submit thread error ({self._submit_fail} in a row): {_e}")
            self._submit_backoff_wait()

    SUBMIT_BACKOFF_MAX = 10.0

    def _y_ping(self) -> bool:
        try:
            http_get(self.y_url.rstrip("/") + "/state", timeout=0.6)
            return True
        except Exception:
            return False

    def _submit_backoff_wait(self):
        _n = min(self._submit_fail, 5)
        _delay = (min(self.submit_interval * (2 ** _n), self.SUBMIT_BACKOFF_MAX)
                  if _n else self.submit_interval)
        _end = time.time() + _delay
        while time.time() < _end:
            time.sleep(min(1.0, max(0.05, _end - time.time())))
            if not self._submit_fail:
                return
            if self._last_submit_net and self._y_ping():
                self.log(f"[{self.chain_id}] y recovered: ending the "
                         f"{_delay:.0f}s backoff early and retrying submission now")
                self._submit_fail = 0
                return

    def _submission_tick(self):
        if self._stuck is not None:
            return
        if not self._reconciled:
            self._reconcile_submitted_with_y()
            if not self._reconciled:
                return
        with self._lock:
            tip = len(self.blocks) - 1
            target = tip - self.submit_lag_m
            if target <= self.submitted_height:
                return
            start = self.submitted_height + 1
        for h in range(start, target + 1):
            with self._lock:
                if h >= len(self.blocks):
                    break
            self._last_submit_net = False
            ok = self._prove_and_submit_one(h)
            if ok:
                self._submit_fail = 0
                self._need_y_logged = False
                with self._lock:
                    self.submitted_height = h
                    blk = self.blocks[h]
                    if getattr(blk, "proof", None):
                        self._z0_checkpoint = blk.proof["public_inputs"]
                    self._save_submission_state()
                    self._prune_proofs()
            else:
                self._submit_fail += 1
                self.log(f"[{self.chain_id}] h{h} submission unsuccessful ({self._submit_fail} in a row),"
                         f" retrying after backoff")
                break

    def _note_prove_failure(self, h: int, err: Exception):
        _msg = f"{type(err).__name__}: {err}"
        _rec = self._prove_fails.get(h)
        if _rec is None or _rec[1] != _msg:
            _rec = [0, _msg]
            self._prove_fails[h] = _rec
        _rec[0] += 1
        if _rec[0] >= 3 and self._stuck is None:
            self._stuck = {"height": int(h), "error": _msg,
                           "tries": int(_rec[0]), "at": time.time()}
            self.log(
                f"[{self.chain_id}] ✗✗ h{h} **proof failure** {_rec[0]} times in a row ({_msg})\n"
                f"    => classified as a **deterministic failure**: the block is persisted, but the current code can never prove it.\n"
                f"    => this is an **implementation bug** (signal: same height, same error, independent of backend availability).\n"
                f"    => fail-stop engaged: re-proving stopped / block production stopped / new txs rejected; data/ kept as is.\n"
                f"    => action: **redeploy** after fixing the code or the circuit (the chain never rolls back; a persisted block is final).")

    def _prove_and_submit_one(self, h: int) -> bool:
        blk = self.blocks[h]
        _tee_ready = (self.tee is None) or bool(getattr(blk, "tee", None))
        if getattr(blk, "proof", None) is not None \
                and _tee_ready \
                and getattr(blk, "mark", None) is not None:
            _what = "proof" if self.tee is None else "proof+multisig"
            self.log(f"[{self.chain_id}] h{h} reusing the stored {_what}"
                     f" (no re-proving / no witness rebuild / no TEE recompute)")
            return self.submit_to_y(blk)
        w = self._gen_witness.get(h)
        if w is None:
            if not getattr(self, "_wit_rebuild_tried", False):
                self._wit_rebuild_tried = True
                self.log(f"[{self.chain_id}] h{h} is missing the proving witness => triggering one ledger rebuild")
                with self._lock:
                    self._rebuild_ledger()
                blk = self.blocks[h] if h < len(self.blocks) else blk
                w = self._gen_witness.get(h)
            if w is None:
                self.log(f"[{self.chain_id}] h{h} still lacks the proving witness after the rebuild => submission paused")
                return False
        _miss = zkp.missing_amount_keys(blk.txs, w.get("amount_lookup"))
        if _miss:
            _e = ChainError(self._wit_missing_msg(_miss), code="WIT_LOOKUP")
            self.log(f"[{self.chain_id}] h{h} ✗ {_e}"
                     f" (excluded from the proof: it would only yield a .cco.amt constraint failure)")
            self._note_prove_failure(h, _e)
            return False
        try:
            _crefs = self._collect_cci_refs(blk.txs, anchor=w.get("cci_anchor"),
                                            height=blk.height)
        except CrossChainNeedY:
            raise
        except ChainError as _e:
            if getattr(_e, "code", "") in ("CCI_SPV", "CCI_MISSING"):
                self.log(f"[{self.chain_id}] h{h} cross-chain witness does not hold (deterministic): {_e}")
                self._note_prove_failure(h, _e)
                return False
            raise
        cci_refs, tree_y, in_spv, ref_meta = (_crefs
                                              if _crefs else (None, None, None, None))
        _auth_spvs = [self._auth_spv_of(tx, blk) for tx in blk.txs]
        if tree_y is None:
            _ar = {int(_s["tree_y_root"]) for _s in _auth_spvs if _s}
            if len(_ar) == 1:
                tree_y = fq_to_hex(int(_ar.pop()))
            elif len(_ar) > 1:
                raise ChainError("authorizations in the same block reference multiple tree_y roots (y sealed a block during packing)")
        if getattr(blk, "proof", None) is not None:
            self.log(f"[{self.chain_id}] h{h} reusing the existing proof (no re-proving)")
        else:
            with self._lock:
                _wit_utxos = self._witness()
                _slot_lookup = dict(self.utxo_slots)
            _t0 = time.time()
            try:
                blk.proof = zkp.prove(
                    blk.header(), blk.txs, _wit_utxos, w["utxo_tree_in"],
                    slot_lookup=_slot_lookup,
                    amount_lookup=w["amount_lookup"], addr_lookup=w["addr_lookup"],
                    balance_in=w["bal_in"], v=2, tree_y=tree_y, hash_y=0,
                    bal_salt=self.bal_salt,
                    cci_refs=cci_refs, in_spv=in_spv,
                    auth_spv=_auth_spvs,
                    xout_tree_in=w["xout_tree_in"], xin_tree_in=w["xin_tree_in"],
                    next_idx_in=w["next_idx_in"],
                    prev_ts=(int(self.blocks[h-1].ts) if h > 0 else 0))
            except Exception as _e:
                if _prove_error_is_infra(_e):
                    self._prove_fails.pop(h, None)
                    self.log(f"[{self.chain_id}] h{h} [hash={_HASH_TAG}] proving backend temporarily unavailable (retryable): {_e}")
                    return False
                self.log(f"[{self.chain_id}] h{h} [hash={_HASH_TAG}] proof generation failed: {_e}\n"
                         + traceback.format_exc())
                self._note_prove_failure(h, _e)
                return False
            self.log(f"[{self.chain_id}] h{h} [hash={_HASH_TAG}] proof done: {time.time() - _t0:.2f}s")
            self._prove_fails.pop(h, None)
        pub_ins = blk.proof["public_inputs"]
        if _DIAG:
            self.log(f"[DIAG prove] h{h} pub_ins.utxo_root={pub_ins.get('utxo_root')} "
                     f"utxo_tree_in_leaves_n={len(w['utxo_tree_in']['leaves'])} "
                     f"leaves={ {int(k): hex(int(v)) for k, v in w['utxo_tree_in']['leaves'].items()} }")
        _has_y = bool(cci_refs) or any(self._auth_spv_of(tx, blk) for tx in blk.txs)
        blk.mark = pub_ins["hash_y"] if _has_y else slot_hex(pub_ins["v"])
        blk.tee = None
        blk.auths = []
        if self.tee:
            from tee_verify import verify_block, TEEReject
            _y_chain_new = []
            _yh_need = -1
            for _m in (ref_meta or []):
                _yhh = (_m.get("y_header") or {}).get("height")
                if _yhh is not None:
                    _yh_need = max(_yh_need, int(_yhh))
            for _s in _auth_spvs:
                if _s and _s.get("y_h") is not None:
                    _yh_need = max(_yh_need, int(_s["y_h"]))
            if _yh_need >= 0:
                _tc = self._tee_client()
                _fn = getattr(_tc, "ychain_height", None)
                _cur = _fn(self.chain_id) if callable(_fn) else None
                if _cur is None:
                    raise RuntimeError(
                        "cannot query the TEE for the confirmed y height (member unreachable) => "
                        "a block with CCI cannot backfill the y prefix, so no block can be produced")
                _from = int(_cur) + 1
                import os as _os2
                if _os2.environ.get("POC_TEE_DEBUG_SEG"):
                    print(f"[seg] h={blk.height} min member cursor={_cur} need={_yh_need} from={_from}")
                while _yh_need >= _from:
                    _to = min(_yh_need, _from + 4095)
                    _r = self._y_query("/y_headers",
                                       {"from": _from, "to": _to})
                    if not isinstance(_r, dict) or not _r.get("ok"):
                        raise RuntimeError(
                            f"failed to fetch the y header range from y (h{_from}..h{_to}): {_r}")
                    _y_chain_new.extend(_r.get("y_headers") or [])
                    _from = _to + 1
            import os as _os3
            if _os3.environ.get("POC_TEE_DEBUG_SEG") and _y_chain_new:
                _e0 = _y_chain_new[0]
                print(f"[seg] segment length={len(_y_chain_new)} entry keys={sorted(_e0.keys()) if isinstance(_e0, dict) else type(_e0).__name__}")
                _n = len(_e0) if isinstance(_e0, (list, tuple)) else -1
                _sig = str(_e0[2])[:16] if _n >= 3 else "<none>"
                print(f"[seg] first entry fields={_n} y sig={_sig}")
            _tee_data = {
                "chain_id": self.chain_id, "header": blk.core(), "txs": blk.txs,
                "state": w["tee_snap"], "in_spv": in_spv,
                "auth_spv": _auth_spvs,
                "cci_src_txs": [m.get("src_tx") for m in (ref_meta or [])],
                "y_headers": [m.get("y_header") for m in (ref_meta or [])],
                "y_tee": [m.get("y_tee") for m in (ref_meta or [])],
                "y_chain_new": _y_chain_new,
                "mark": blk.mark,
            }
            _ok, _why, _derived = verify_block(
                self.chain_id, _tee_data["header"], blk.txs, _tee_data["state"],
                in_spv=in_spv, cci_src_txs=_tee_data["cci_src_txs"],
                y_headers=_tee_data["y_headers"], y_tee=_tee_data["y_tee"],
                auth_spv=_tee_data.get("auth_spv"),
                y_pubkey=(self.y_pubkey.hex() if self.y_pubkey else None),
                advisory=True)
            if not _ok:
                self.log(f"[{self.chain_id}] h{h} TEE host pre-check did not pass"
                         f" (informational only, still asking the enclave for the authoritative verdict): {_why}")
            try:
                _tee_rep = self._tee_client().attest_block(
                    self.chain_id, blk.height, blk.prev_hex, blk.txroot,
                    blk.mark, block_data=_tee_data)
            except Exception as _e:
                if _prove_error_is_infra(_e):
                    self.log(f"[{self.chain_id}] h{h} TEE temporarily unavailable (retryable): {_e}")
                    self._last_attest_err = {"height": int(h), "at": time.time(), "error": str(_e)[:300]}
                    return False
                _rr = getattr(_e, "refused_reasons", None) or {}
                _lagm = [m for m, why in _rr.items() if _tee_lag_reason(why)]
                if _rr and _lagm and len(_lagm) == len(_rr):
                    self.log(f"[{self.chain_id}] h{h} TEE members lag behind (recoverable, not fatal): "
                             f"{ {m: str(_rr[m])[:160] for m in _lagm} }")
                    for _m in _lagm:
                        try:
                            self.log(f"[{self.chain_id}] backfill result {_m}: "
                                     f"{self.resync_tee_member(_m)}")
                        except Exception as _e2:
                            self.log(f"[{self.chain_id}] backfill {_m} raised: {_e2}")
                    self._tee_lag = {"height": int(h), "members": sorted(_lagm),
                                     "reason": "enclave cursor lags (point 0b / point 6c not contiguous)",
                                     "at": time.time()}
                    return False
                if _rr:
                    self.log(f"[{self.chain_id}] h{h} TEE refused to sign (deterministic): {_e}")
                    self._last_attest_err = {"height": int(h), "at": time.time(), "error": str(_e)[:300]}
                    self._note_prove_failure(
                        h, ChainError(f"TEE refused to sign: {_e}", code="TEE_REJECT"))
                else:
                    self.log(f"[{self.chain_id}] h{h} not enough TEE signatures (retryable): {_e}")
                    self._last_attest_err = {"height": int(h), "at": time.time(), "error": str(_e)[:300]}
                return False
            _ref = _tee_rep.pop("refused_reasons", None) or {}
            blk.tee = _tee_rep
            self._tee_lag = None
            self._last_attest_err = None
            _lag = [m for m, why in _ref.items() if _tee_lag_reason(why)]
            if _lag:
                self.log(f"[{self.chain_id}] h{h} member {_lag} lacks x block history "
                         f"=> backfilling automatically (verify only, not submitted): "
                         + str({m: str(_ref[m])[:160] for m in _lag}))
                for _m in _lag:
                    try:
                        self.log(f"[{self.chain_id}] backfill result {_m}: "
                                 f"{self.resync_tee_member(_m)}")
                    except Exception as _e:
                        self.log(f"[{self.chain_id}] backfill {_m} raised: {_e}")
        for tx in blk.txs:
            if tx.auth and tx.auth.get("payload") is not None:
                _a = {"payload": tx.auth["payload"]}
                _spv = self._auth_spv_of(tx, blk)
                if _spv:
                    _a["spv"] = _spv
                blk.auths.append(_a)
        if ref_meta:
            self._persist_refs(blk, ref_meta)
        self._persist_attestation(blk)
        if getattr(blk, "proof", None) is not None:
            self._save_proof(blk)
        return self.submit_to_y(blk)

    def _tee_client(self):
        c = getattr(self, "_tee_coord", None)
        if c is not None:
            return c
        _cfg = dict(self.tee)
        if self.y_pubkey:
            _cfg["y_pubkey_hex"] = self.y_pubkey.hex()
        if (self.tee or {}).get("backend") == "http":
            from tee_http import MultisigTEE
            c = MultisigTEE(_cfg)
        else:
            from tee_sim import coordinator as _sim_coord
            c = _sim_coord(_cfg)
        self._tee_coord = c
        return c

    def resync_tee_member(self, member: str) -> dict:
        cli = self._tee_client()
        if not hasattr(cli, "sync_member"):
            return {"ok": False, "reason": "the TEE backend does not support per-member backfill (http mode only)"}
        try:
            cur = (cli.member_cursor(member, self.chain_id) or {}).get("hash")
        except Exception as e:
            return {"ok": False, "reason": f"failed to query the member cursor: {e}"}
        start = 0
        if cur:
            _want = str(cur).lower()
            for b in self.blocks:
                if block_header_hash_hex({"chain_id": self.chain_id, "height": b.height,
                                          "prev": b.prev_hex, "txroot": b.txroot,
                                          "ts": int(b.ts)}) == _want:
                    start = b.height + 1
                    break
            else:
                return {"ok": False,
                        "reason": f"member cursor {_want[:16]}... is not in this chain's block headers (needs a full rebuild)"}
        if start >= len(self.blocks):
            return {"ok": True, "noop": True, "start": start,
                    "reason": f"this member is already caught up to h{start - 1}"}
        try:
            _ycur = cli.member_ychain(member, self.chain_id)
        except Exception:
            _ycur = None
        datas, gap = [], None
        for h in range(start, len(self.blocks)):
            blk = self.blocks[h]
            w = self._gen_witness.get(h)
            _is_cci = any(self._xin_src(i) for tx in blk.txs for i in tx.inputs)
            if _is_cci:
                try:
                    _r2, _ty2, _in_spv, _meta2 = self._collect_cci_refs(
                        blk.txs, anchor=None, height=blk.height)
                except Exception as _e:
                    gap = (h, f"CCI witness rebuild failed: {type(_e).__name__}: {_e}")
                    break
                _cci_src = [m.get("src_tx") for m in (_meta2 or [])]
                _yhdr = [m.get("y_header") for m in (_meta2 or [])]
                _ytee = [m.get("y_tee") for m in (_meta2 or [])]
            else:
                _in_spv, _cci_src, _yhdr, _ytee = None, None, None, None
            _auth_spv = [self._auth_spv_of(tx, blk) for tx in blk.txs]
            _need = -1
            for _s in _auth_spv:
                if _s and _s.get("y_h") is not None:
                    _need = max(_need, int(_s["y_h"]))
            for _m in (_yhdr or []):
                _hh = (_m or {}).get("height")
                if _hh is not None:
                    _need = max(_need, int(_hh))
            _ynew = []
            if _need >= 0:
                if _ycur is None:
                    gap = (h, "cannot find this member's y-prefix cursor (enclave unreachable)")
                    break
                if _need > _ycur:
                    _from2, _fail = _ycur + 1, None
                    try:
                        while _need >= _from2:
                            _to = min(_need, _from2 + 4095)
                            _r = self._y_query("/y_headers",
                                               {"from": _from2, "to": _to})
                            if not isinstance(_r, dict) or not _r.get("ok"):
                                _fail = f"failed to fetch the y header range from y (h{_from2}..h{_to})"
                                break
                            _ynew.extend(_r.get("y_headers") or [])
                            _from2 = _to + 1
                    except Exception as e:
                        _fail = f"fetching the y header range from y raised: {e}"
                    if _fail:
                        gap = (h, _fail)
                        break
                    _ycur = _need
            _state_min = {"bal_salt": self.bal_salt,
                          "y_pubkey": (self.y_pubkey.hex()
                                       if self.y_pubkey else None)}
            datas.append({"chain_id": self.chain_id, "header": blk.core(),
                          "txs": blk.txs, "state": _state_min,
                          "in_spv": _in_spv, "cci_src_txs": _cci_src,
                          "auth_spv": _auth_spv or None,
                          "y_headers": _yhdr, "y_tee": _ytee,
                          "y_chain_new": _ynew,
                          "mark": blk.mark})
        if not datas:
            return {"ok": False, "start": start,
                    "reason": f"no block to backfill (h{start}: {gap[1] if gap else 'no witness'})"}
        rep = cli.sync_member(member, self.chain_id, datas)
        rep.update({"start": start, "sent": len(datas)})
        if gap:
            rep["gap"] = {"height": gap[0], "reason": gap[1]}
        return rep

    def _save_submission_state(self):
        _st = {"submitted_height": self.submitted_height,
               "z0": self._z0_checkpoint}
        _hh = ""
        if 0 <= self.submitted_height < len(self.blocks):
            _hh = self.blocks[self.submitted_height].hash.hex()
        _st["state_header_hash"] = _hh
        _st["state_digest"] = state_digest(_st)
        _st["state_binding"] = state_binding(_st, _hh)
        self.store.save_state(_st)

    def _load_submission_state(self):
        try:
            _st = self.store.load_state()
        except Exception:
            return
        if not _st:
            return
        _want = _st.get("state_digest")
        if not _want:
            return
        try:
            _got = state_digest(_st)
        except Exception:
            return
        if _got != _want:
            self.log(f"[{self.chain_id}] state.json digest does not match, ignoring it"
                     f" (the x ledger is rebuilt by replay)")
            return
        _sh = int(_st.get("submitted_height", -1))
        _hh = _st.get("state_header_hash")
        _hdr_rec = self.store.load_header(_sh) if _sh >= 0 else None
        _hh2 = (_hdr_rec or {}).get("hash")
        if not _hh or _hh != _hh2:
            self.log(f"[{self.chain_id}] state.json header binding mismatch, ignoring it"
                     f" (block header of checkpoint h{_sh} is unavailable)")
            return
        _wb = _st.get("state_binding")
        if not _wb or _wb != state_binding(_st, _hh):
            self.log(f"[{self.chain_id}] state.json has no binding value or it does not match, ignoring it"
                     f" (checkpoint h{_sh} is not trustworthy)")
            return
        self.submitted_height = _sh
        self._z0_checkpoint = _st.get("z0")
        self.log(f"[{self.chain_id}] submit checkpoint: submitted up to h{_sh}")

    def _reconcile_submitted_with_y(self):
        try:
            st = self._y_query("/state", {})
        except Exception as _e:
            if not getattr(self, "_reconcile_warned", False):
                self.log(f"[{self.chain_id}] checkpoint reconciliation temporarily unavailable ({_e}), the submit thread will retry")
                self._reconcile_warned = True
            return
        _ch = (st or {}).get("chains") or {}
        if self.chain_id not in _ch:
            return
        try:
            yl = int((_ch.get(self.chain_id) or {}).get("last_height", -1))
        except (TypeError, ValueError):
            return
        if self.submitted_height > yl:
            _bad, _hh = self.submitted_height, ""
            if 0 <= _bad < len(self.blocks):
                _hh = self.blocks[_bad].hash.hex()
            _has = True
            if _hh:
                try:
                    _r = self._y_query("/header_by_hash", {"hash": _hh})
                    _has = bool((_r or {}).get("exists"))
                except Exception:
                    _has = True
            if not _has:
                self.log(f"[{self.chain_id}] ✗ y has no h{_bad} (checkpoint h{_bad} is ahead of"
                         f" what y has included, h{yl}) => rolling the checkpoint back and re-proving")
                self.submitted_height = yl
                try:
                    self._save_submission_state()
                except Exception as _e:
                    self.log(f"[{self.chain_id}] failed to persist the rollback result: {_e}")
        self._reconciled = True
        tip = len(self.blocks) - 1
        new = min(max(self.submitted_height, yl), tip)
        if new != self.submitted_height:
            self.log(f"[{self.chain_id}] checkpoint reconciliation: {self.submitted_height} -> {new}"
                     f" (y has included up to h{yl}, local tip={tip})")
            self.submitted_height = new
            try:
                self._save_submission_state()
            except Exception as _e:
                self.log(f"[{self.chain_id}] failed to persist the reconciliation result: {_e}")

    def _y_query(self, path: str, obj: dict):
        if self.y_inproc is not None:
            return self.y_inproc(path, obj)
        return http_get(self.y_url.rstrip("/") + path, obj)

    def _verify_cci_witness(self, src, ref_hex, index, src_height,
                            hdr_rec, q, yh, w, rec):
        from model import blake3_hash as _ah
        from zkcore.merkle import root_from_path as _rfp

        def _root(leaf, sibs, bits, what):
            try:
                return _rfp(leaf, sibs, [int(b) for b in bits])
            except Exception as e:
                raise ChainError(f"point 7 {what} path replay failed: {e}",
                                 code="CCI_SPV") from e

        ref_bytes = bytes.fromhex(ref_hex)
        _l1 = _root(elem_of(ref_bytes), w["tx_sib"], w["tx_bit"], "Level-1")
        try:
            _txroot = slot_hex(hdr_rec["txroot"])
        except Exception as e:
            raise ChainError(f"invalid source block txroot: {e}", code="CCI_SPV") from e
        if _l1 != _txroot:
            raise ChainError(
                f"point 7 Level-1 SPV fails: source tx {ref_hex[:12]}... is not in "
                f"the txroot of {src} h{src_height}"
                " (the import record's tx_sib/tx_index cannot be trusted)", code="CCI_SPV")
        try:
            _wc_i = slot_hex(w["c"]) if isinstance(w["c"], str) else int(w["c"])
        except Exception as e:
            raise ChainError(f"point 7 invalid source chain id w.c: {e}", code="CCI_SPV") from e
        if _wc_i != int(chain_elem(src)):
            raise ChainError(
                f"point 7 source chain mismatch: w.c={fq_to_hex(_wc_i)[:12]}... != declared {src}",
                code="CCI_SPV")
        _leaf2 = _ah([w["c"], w["h"], w["p"], w["t"], w["k"]])
        _l2 = _root(_leaf2, w["h_sib"], w["h_bit"], "Level-2")
        try:
            _root_y = slot_hex(str(q.get("included_root") or ""))
            _yh_root = slot_hex(str(yh.get("root_y") or ""))
        except Exception as e:
            raise ChainError(f"y side root_y missing/invalid: {e}", code="CCI_SPV") from e
        if _l2 != _root_y:
            raise ChainError(
                f"point 7 Level-2 SPV fails: source block header {src} h{src_height} is not in "
                f"the root_y of y h{q.get('y_height')}", code="CCI_SPV")
        if _root_y != _yh_root:
            raise ChainError(
                f"point 7 root_y does not match the y header commitment: {fq_to_hex(_root_y)[:12]}... != "
                f"{fq_to_hex(_yh_root)[:12]}... (root_y taken from the wrong place)",
                code="CCI_SPV")
        _yhdr = _ah([w["y_c"], w["y_h"], w["y_p"], w["y_r"], w["y_t"]])
        _l3 = _root(_yhdr, w["ybit_sib"], w["ybit_bit"], "tree_y")
        try:
            _tree_y = slot_hex(_tree_y_of(q, f"cross-chain SPV for {src} h{src_height}"))
        except ChainError:
            raise
        except Exception as e:
            raise ChainError(f"y side tree_y root missing/invalid: {e}",
                             code="CCI_SPV") from e
        if fq_to_hex(_yhdr) != str(yh.get("hash") or "").lower():
            raise ChainError(
                f"point 7 the y header in the witness does not match y_header.hash: "
                f"{fq_to_hex(_yhdr)[:12]}... != {str(yh.get('hash'))[:12]}…"
                " (the header and the witness are not the same header)", code="CCI_SPV")
        if _l3 != _tree_y:
            raise ChainError(
                f"point 7 y block header is not in tree_y (inclusion block of {src} h{src_height} "
                f"y h{q.get('y_height')})", code="CCI_SPV")
        _slot = sum((1 << d) * int(b) for d, b in enumerate(w["ybit_bit"]))
        if _slot != int(yh["height"]):
            raise ChainError(
                f"point 7 tree_y slot {_slot} != y height {int(yh['height'])}"
                " (y header attached to the wrong slot)", code="CCI_SPV")
        if _ah(w["src_elems"]) != fq_bytes(ref_bytes):
            raise ChainError(
                f"point 7 source txid recompute mismatch: {ref_hex[:12]}..."
                " (src_tx body does not match the record)", code="CCI_SPV")
        if str((rec.get("src_tx") or {}).get("chain_id", "")) != src:
            raise ChainError(
                f"point 7 source tx chain={(rec.get('src_tx') or {}).get('chain_id')!r} "
                f"!= source chain {src!r} (CCI {ref_hex[:12]}...)", code="CCI_SPV")
        try:
            _src_out = rec["src_tx"]["out"][index]
        except Exception as e:
            raise ChainError(
                f"point 7 source tx has no output index={index} (CCI {ref_hex[:12]}...)",
                code="CCI_SPV") from e
        if str(_src_out.get("dst", "")) != self.chain_id:
            raise ChainError(
                f"point 7 source output dst={_src_out.get('dst')!r} is not this chain {self.chain_id!r}"
                f" (CCI {ref_hex[:12]}...: a local output cannot be imported as a cross-chain output)",
                code="CCI_SPV")
        try:
            _amt_src = int(_src_out["amount"])
        except Exception as e:
            raise ChainError(
                f"point 7 source tx output amount is invalid at index={index} (CCI {ref_hex[:12]}...)",
                code="CCI_SPV") from e
        _amt_rec = rec.get("amount")
        if _amt_rec is not None and int(_amt_rec) != _amt_src:
            raise ChainError(
                f"point 7 imported amount {int(_amt_rec)} != source CCO output amount {_amt_src}"
                f" (over-minting defence, CCI {ref_hex[:12]}...)", code="CCI_SPV")

    def _collect_cci_refs(self, txs, anchor=None, height=None):
        claims = []
        for ti, tx in enumerate(txs):
            for i in tx.inputs:
                _s = self._xin_src(i)
                if _s:
                    claims.append((ti, i.ref_txid.hex(), int(i.index), _s))
        if not claims:
            return None
        recs = {(str(e.get("src")), str(e.get("ref")), int(e.get("index", -1))): e
                for e in self.imported if "ref" in e}
        refs, in_spv, ref_meta = [], [], []
        _roots = set()
        _snap_q = dict((anchor or {}).get("q") or {})
        _snap_root = str((anchor or {}).get("root") or "")
        for (ti, ref, index, src) in claims:
            rec = recs.get((src, ref, index))
            if rec is None and height is not None:
                rec = self._read_ref_pair(int(height), int(ti),
                                          want=(src, ref, int(index)))
                if rec is not None:
                    self.log(f"[{self.chain_id}] h{height} rebuilt consumed imports from ref/r,s "
                             f"{src}/{ref[:12]}:{index}")
            if rec is None:
                raise ChainError(
                    f"cross-chain input {src}/{ref[:12]}:{index} has neither an unspent import record nor "
                    f"can be rebuilt from ref/r,s (data missing/tampered, an unverified cross-chain UTXO)",
                    code="CCI_MISSING")
            sh = rec.get("spv_height")
            if sh is None:
                raise ChainError(f"import record is missing spv_height: {src}/{ref[:12]}:{index}")
            hdr_rec = self.src_headers.get((src, int(sh)))
            if not hdr_rec and rec.get("x_header"):
                hdr_rec = rec["x_header"]
            if not hdr_rec:
                raise ChainError(
                    f"the source block header {src} h{sh} referenced by the cross-chain input is not on the verified header chain"
                    f" (and the import record has no offline copy)")
            q = _snap_q.get((src, int(sh)))
            if q is None:
                try:
                    q = self._y_query("/inclusion",
                                      {"chain_id": src, "height": int(sh)})
                except Exception as _e:
                    raise CrossChainNeedY(
                        f"cross-chain settlement needs y reachable (no packing-time anchor snapshot): fetching "
                        f"the level-1 SPV for {src} h{sh} from y failed ({str(_e)[:80]})") from _e
                if not (q and q.get("exists")):
                    _seen = None
                    try:
                        _st = self._y_query("/state", {}) or {}
                        _seen = int(((_st.get("chains") or {}).get(src) or {}).get("last_height", -1))
                    except Exception:
                        _seen = None
                    if _seen is None:
                        _where = "y did not answer /state, so its inclusion progress is unknown"
                    elif _seen < int(sh):
                        _where = (f"y has only included {src} up to h{_seen} (this header is h{sh}): "
                                  f"y has not sealed a block containing it yet")
                    else:
                        _where = (f"y claims {src} is included up to h{_seen} (this header is h{sh}), "
                                  f"so its anchor record is missing or pruned and the header must be re-submitted")
                    raise ChainError(
                        f"source block header {src} h{sh} is not included in y (level-1 SPV anchor missing; {_where}). "
                        f"Not waiting: re-submit the packing after y seals that block, or repair the missing header at the source.",
                        code="CCI_NOT_IN_Y")
            _qsh = q.get("src_header") if isinstance(q, dict) else None
            if hdr_rec.get("ts") is None and isinstance(_qsh, dict) \
                    and int(_qsh.get("height", -1)) == int(sh) \
                    and str(_qsh.get("hash") or "").lower() \
                    == str(hdr_rec.get("hash") or "").lower():
                hdr_rec = dict(hdr_rec, ts=_qsh.get("ts"))
            yh = _y_header_verified(q.get("y_header"))
            _tyr = _tree_y_of(q, f"cross-chain SPV for {src} h{sh}")
            _roots.add(str(_tyr))
            refs.append({"src": src, "txid": ref, "index": index,
                         "src_height": int(sh), "src_hash": hdr_rec["hash"]})
            ybit_sib = q.get("tree_y_siblings")
            if not ybit_sib:
                raise ChainError(
                    f"y's /inclusion response is missing the tree_y path (tree_y_siblings)"
                    f"-- is the y side not upgraded to tree_y yet?")
            if len(ybit_sib) != SXA.TREE_Y_DEPTH:
                raise ChainError(
                    f"tree_y path length mismatch: expected {SXA.TREE_Y_DEPTH}, "
                    f"got {len(ybit_sib)}")
            _src_elems = txid_elems_of_tx_dict(rec["src_tx"])
            _w = {
                "c": chain_elem(src), "h": int(int(sh)),
                "p": slot_hex(hdr_rec["prev"]),
                "t": slot_hex(hdr_rec["txroot"]),
                "k": mark_to_fq(hdr_rec.get("mark")),
                "h_sib": [slot_hex(x) for x in q["siblings"]],
                "h_bit": [int(b) for b in idx_bits(q["index"], SXA.YDEPTH)],
                "tx_sib": [slot_hex(x) for x in rec["tx_sib"]],
                "tx_bit": [int(b) for b in idx_bits(rec["tx_index"], SXA.TXDEPTH)],
                "y_c": int(chain_elem(yh["chain_id"])),
                "y_h": int(int(yh["height"])),
                "y_p": slot_hex(yh["prev"]),
                "y_r": slot_hex(yh["root_y"]),
                "y_t": int(int(yh["ts"])),
                "ybit_sib": [slot_hex(x) for x in ybit_sib],
                "ybit_bit": [int(b) for b in idx_bits(yh["height"], SXA.TREE_Y_DEPTH)],
                "src_elems": _src_elems,
            }
            self._verify_cci_witness(src, ref, index, int(sh), hdr_rec, q, yh,
                                     _w, rec)
            in_spv.append(_w)
            ref_meta.append({
                "tx_index": ti,
                "src": src, "txid": ref, "index": index,
                "src_height": int(sh), "src_hash": hdr_rec["hash"],
                "x_header": {"chain_id": src, "height": int(sh),
                             "prev": hdr_rec["prev"], "txroot": hdr_rec["txroot"],
                             "ts": hdr_rec.get("ts"),
                             "hash": hdr_rec["hash"], "mark": hdr_rec.get("mark")},
                "y_header": q.get("y_header"),
                "y_tee": q.get("y_tee"),
                "y_inclusion": {"y_height": q["y_height"], "index": q["index"],
                                "included_root": q["included_root"],
                                "siblings": q.get("siblings")},
                "tx_spv": {"out_index": index, "tx_index": rec["tx_index"],
                           "siblings": rec["tx_sib"], "txroot": hdr_rec["txroot"],
                           "leaf": ref},
                "src_tx": rec["src_tx"],
            })
        if len(_roots) == 1:
            tree_y_hex = next(iter(_roots))
        elif len(_roots) > 1:
            raise ChainError(
                "y sealed another block while fetching the level-1 SPV (got multiple tree_y roots) => retry this block"
                "(roots are append-only, one refetch realigns)")
        else:
            raise CrossChainNeedY(
                "cross-chain settlement needs y reachable (no packing-time anchor snapshot): no tree_y root obtained")
        if _snap_root and tree_y_hex != _snap_root:
            raise ChainError(
                f"anchor snapshot is self-contradictory: root {tree_y_hex[:12]}... != snapshot root {_snap_root[:12]}...")
        if not tree_y_hex:
            tree_y_hex = ZERO_HEX
        return refs, tree_y_hex, in_spv, ref_meta

    def _persist(self, blk):
        for j, tx in enumerate(blk.txs):
            self.store.save_tx(blk.height, j, tx.to_json())
        self.store.save_header(blk.header())
        for j, tx in enumerate(blk.txs):
            self.txid_index[tx.txid.hex()] = (blk.height, j)

    def _proof_dir(self) -> str:
        return os.path.join(self.store.root, "proof")

    def _proof_path(self, h: int) -> str:
        return os.path.join(self._proof_dir(), f"h{int(h)}.json")

    def _save_proof(self, blk):
        try:
            os.makedirs(self._proof_dir(), exist_ok=True)
            hh = blk.hash.hex()
            body = {"height": int(blk.height), "block_header_hash": hh,
                    "proof": blk.proof}
            rec = dict(body)
            rec["state_header_hash"] = hh
            rec["state_digest"] = blake3_bytes_hex(
                b"proof_v1|" + canonical(body))
            rec["state_binding"] = blake3_bytes_hex(
                f"binding|{rec['state_digest']}|{hh}".encode())
            self.store._write(self._proof_path(blk.height), rec)
        except Exception as e:
            self.log(f"[{self.chain_id}] h{blk.height} failed to persist the proof: {e}")

    def _load_proofs(self):
        try:
            names = os.listdir(self._proof_dir())
        except OSError:
            return 0
        n = 0
        for name in names:
            if not (name.startswith("h") and name.endswith(".json")):
                continue
            try:
                h = int(name[1:-5])
            except ValueError:
                continue
            if h >= len(self.blocks) or h <= int(self.submitted_height) - 512:
                self._drop_proof(h)
                continue
            if h <= self.submitted_height:
                continue
            try:
                rec = self.store._read(self._proof_path(h)) or {}
                blk = self.blocks[h]
                hh = blk.hash.hex()
                if rec.get("state_header_hash") != hh or \
                        rec.get("state_digest") != blake3_bytes_hex(
                            b"proof_v1|" + canonical(
                                {"height": int(rec.get("height", -1)),
                                 "block_header_hash": rec.get("block_header_hash"),
                                 "proof": rec.get("proof")})) or \
                        rec.get("state_binding") != blake3_bytes_hex(
                            f"binding|{rec['state_digest']}|{hh}".encode()):
                    raise ValueError("digest/binding mismatch")
                blk.proof = rec["proof"]
                n += 1
            except Exception as e:
                self.log(f"[{self.chain_id}] proof cache {name} unusable ({e}) => this block will be re-proven")
                self._drop_proof(h)
                continue
        if n:
            self.log(f"[{self.chain_id}] reused the local proof cache for {n} blocks"
                     f" (no re-proving, h>{self.submitted_height})")
        return n

    def _drop_proof(self, h: int):
        try:
            os.unlink(self._proof_path(h))
        except OSError:
            pass

    def _prune_proofs(self, keep: int = 512):
        cut = int(self.submitted_height) - int(keep)
        if cut < 0:
            return
        try:
            names = os.listdir(self._proof_dir())
        except OSError:
            return
        for name in names:
            if not (name.startswith("h") and name.endswith(".json")):
                continue
            try:
                h = int(name[1:-5])
            except ValueError:
                continue
            if h <= cut:
                self._drop_proof(h)

    def _persist_attestation(self, blk):
        try:
            self.store.save_header(blk.header(), extra={
                "mark": getattr(blk, "mark", None),
                "tee": getattr(blk, "tee", None),
                "auths": getattr(blk, "auths", None) or []})
        except Exception as e:
            self.log(f"[{self.chain_id}] h{blk.height} failed to persist submit metadata: {e}")

    @staticmethod
    def _seal_ref(obj: dict, src_hash_hex: str) -> dict:
        out = {k: v for k, v in (obj or {}).items()
               if k not in ("state_digest", "state_binding", "state_header_hash")}
        out["state_header_hash"] = str(src_hash_hex).lower()
        out["state_digest"] = imp_digest(out)
        out["state_binding"] = imp_binding(out, out["state_header_hash"])
        return out

    def _persist_refs(self, blk, ref_meta):
        h = blk.height
        for m in ref_meta:
            j = m["tx_index"]
            _r = {
                "kind": "referenced_tx",
                "src": m["src"], "txid": m["txid"], "index": m["index"],
                "src_height": m["src_height"], "src_hash": m["src_hash"],
                "src_header": m["x_header"],
                "src_tx": m["src_tx"],
            }
            self.store.save_ref(f"r{h}_{j}.json",
                                self._seal_ref(_r, m["src_hash"]))
            _s = {
                "kind": "spv_proof",
                "src": m["src"], "txid": m["txid"], "index": m["index"],
                "src_height": m["src_height"], "src_hash": m["src_hash"],
                "y_header": m["y_header"],
                "y_tee": m.get("y_tee"),
                "y_inclusion": m["y_inclusion"],
                "x_header": m["x_header"],
                "x_tx_spv": m["tx_spv"],
            }
            self.store.save_ref(f"s{h}_{j}.json",
                                self._seal_ref(_s, m["src_hash"]))
            _impnm = f"imp_{m['src']}_{m['txid'][:16]}_{m['index']}.json"
            try:
                self.store.delete_ref(_impnm)
            except Exception:
                pass
            self.imported = [e for e in self.imported
                             if not (str(e.get("src")) == str(m["src"])
                                     and str(e.get("ref")) == str(m["txid"])
                                     and int(e.get("index", -1)) == int(m["index"]))]
        self.log(f"[{self.chain_id}] h{h} wrote {len(ref_meta)} ref/r,s file pairs"
                 f" (and cleared the matching imp_ files)")

    def find_txs(self, pub=None, remark=None, limit=50, from_=0):
        out = []
        for b in reversed(self.blocks):
            for i, t in enumerate(b.txs):
                if remark is not None and t.remark != remark:
                    continue
                if pub is not None and not any(getattr(o, "addr", b"").hex() == pub
                                               for o in t.outputs):
                    continue
                out.append({"height": b.height, "index": i, "txid": t.txid.hex(),
                            "remark": t.remark,
                            "outs": [(o.amount, o.dst) for o in t.outputs]})
        lim = max(1, int(limit))
        return out[from_:from_ + lim]

    def _reserve_claim_slots(self, txs):
        return 0

    def _assert_balance_ok(self):
        if self.balance < 0:
            raise ChainError(
                f"cumulative balance is negative: {self.balance} (point 10: circuit range64 is unsatisfiable;"
                f"TEE point 5 uses the same convention)", code="BALANCE_NEG")
        if self.balance >= _AMT_MAX:
            raise ChainError(f"cumulative balance must be < 2^64: {self.balance}",
                             code="AMT_RANGE")

    def _auth_expiry_cap(self) -> int:
        try:
            _w = int(self.params.get("auth_expiry_height",
                                     AUTH_EXPIRY_HEIGHT))
        except (TypeError, ValueError):
            _w = AUTH_EXPIRY_HEIGHT
        return min(max(_w, 1), 1 << 32)

    def _assert_block_provable(self, txs):
        _n = len(txs)
        if _n > MAX_TXS_PER_BLOCK:
            raise ChainError(
                f"tx count in block {_n} > circuit limit {MAX_TXS_PER_BLOCK} (=2^{SXA.TXDEPTH}): "
                f"tx_idx has only {SXA.TXDEPTH} bits, so this block cannot be proven",
                code="BLOCK_TOO_LARGE")
        _n_local = sum(1 for tx in txs for o in tx.outputs
                       if o.dst == self.chain_id)
        _cap = 1 << SXA.DEPTH
        if self.next_idx + _n_local > _cap:
            raise ChainError(
                f"UTXO sequence slots exhausted: next_idx {self.next_idx} + {_n_local} new in this block "
                f"> 2^{SXA.DEPTH} (uc_slot is {SXA.DEPTH} bits; beyond that the block cannot be proven)",
                code="UTXO_SLOT_EXHAUSTED")
        _blk_in, _blk_xin = set(), set()
        for tx in txs:
            for i in tx.inputs:
                if i.key in _blk_in:
                    raise ChainError(
                        f"double spend inside the block: UTXO {i.key} appears in two txs"
                        f" (tx {tx.txid.hex()[:12]}...) -- the mempool was bypassed or tampered with",
                        code="DUP_INPUT")
                _blk_in.add(i.key)
                if self._xin_src(i):
                    _xk = xin_key(i.ref_txid, self.chain_id)
                    if _xk in _blk_xin:
                        raise ChainError(
                            f"duplicate cross-chain input inside the block: key {_xk.hex()[:12]}... appears twice"
                            f" (tx {tx.txid.hex()[:12]}...) -- a second insert into the same circuit slot has no solution",
                            code="DUP_INPUT")
                    _blk_xin.add(_xk)
        _h_now = len(self.blocks)
        _cap = self._auth_expiry_cap()
        for tx in txs:
            a = getattr(tx, "auth", None)
            if not a:
                continue
            try:
                _exp = int((a.get("payload") or {}).get("expiry_height"))
            except (TypeError, ValueError):
                continue
            if _exp - _h_now > _cap:
                raise ChainError(
                    f"authorization expiry_height too far: {_exp} - block height {_h_now} = "
                    f"{_exp - _h_now} > window {_cap} (requires expiry_height <= block height + "
                    f"{_cap}; tx {tx.txid.hex()[:12]}...) -- the circuit expiry is a 32-bit difference,"
                    f"so this block can never be proven", code="AUTH_EXPIRY_TOO_FAR")
        _blk_auth = set()
        for tx in txs:
            if not tx.auth:
                continue
            _h = auth_hash_of(tx.auth)
            if _h in _blk_auth:
                raise ChainError(
                    f"duplicate authorization inside the block: the same auth appears in two txs (tx "
                    f"{tx.txid.hex()[:12]}...) -- a second insert into the same circuit slot has no solution",
                    code="DUP_AUTH")
            if _h in self.auth_seen:
                raise ChainError(
                    f"authorization already used (hash {int(_h):#x}) -- the slot is taken, "
                    f"the circuit has no solution; this is a replay",
                    code="AUTH_REPLAY")
            _blk_auth.add(_h)
        _blk_decl = set()
        for tx in txs:
            for _i in tx.inputs:
                _d0 = getattr(_i, "decl", None)
                if not (_d0 and _d0.get("offline") and _d0.get("nonce")):
                    continue
                _nk = _decl_key(_d0.get("addr"), _d0["nonce"])
                if _nk in _blk_decl or self._decl_nonce_used(_d0.get("addr"),
                                                            _d0["nonce"]):
                    raise ChainError(
                        f"duplicate offline ticket number inside the block ({_nk[:12]}..., tx "
                        f"{tx.txid.hex()[:12]}...) -- the same offline ticket redeemed twice",
                        code="DECL_REPLAY")
                _blk_decl.add(_nk)

    def _execute(self, tx: Transaction, block_ts: int):
        from identity_bls import key_id_deadline_ms, split_key_id as _split_key_id
        in_total = 0
        _in_by_acct, _out_by_acct = {}, {}
        _seen_in = set()
        for i in tx.inputs:
            if i.decl is not None and i.decl.get("offline"):
                _due0 = self._offline_due_ms(i.decl)
                _blk_ms = int(block_ts) * 1000
                if _blk_ms >= _due0:
                    raise ChainError(
                        f"ledger execution rejected: offline ticket expired (block time {_blk_ms} >= "
                        f"bts+N {_due0},tx {tx.txid.hex()[:12]}...)",
                        code="DECL_EXPIRED")
                _fid_x = str((i.decl or {}).get("from_id") or "")
                try:
                    _sub_x, _ymd_x, _kerr_x = _split_key_id(_fid_x)
                except Exception:
                    _sub_x, _ymd_x, _kerr_x = _fid_x, None, "blspy unavailable"
                if _kerr_x:
                    raise ChainError(
                        f"ledger execution rejected: invalid offline ticket from_id ({_kerr_x}): "
                        f"{_fid_x!r}", code="DECL_KEY_FMT")
                _bts_x = int((i.decl or {}).get("b_ts") or 0)
                if _bts_x > _blk_ms + DECL_TS_SKEW_MS:
                    raise ChainError(
                        f"ledger execution rejected: ticket bts is ahead of block time {_bts_x} > "
                        f"{_blk_ms + DECL_TS_SKEW_MS}(tx {tx.txid.hex()[:12]}...)",
                        code="DECL_TS")
                if _ymd_x is not None:
                    try:
                        _kend_x = key_id_deadline_ms(_fid_x)[1]
                    except ValueError as _e:
                        raise ChainError(
                            f"ledger execution rejected: the offline ticket from_id expiry cannot be parsed: {_e}",
                            code="DECL_KEY_FMT") from _e
                    if _blk_ms >= _kend_x:
                        raise ChainError(
                            f"ledger execution rejected: identity key expired (block time {_blk_ms} >= "
                            f"{_kend_x},{_fid_x})", code="DECL_KEY_EXPIRED")
            _u_sw = self.utxos.get(i.key)
            if _u_sw is not None:
                _reg_sw = self.offline_rule(recipient_to_json(_u_sw.addr))
                if (_reg_sw is not None
                        and self._offline_acct_to_main(tx, _reg_sw)
                        and not (int(block_ts) * 1000 > int(_reg_sw["sweep_ms"]))):
                    raise ChainError(
                        f"ledger execution rejected: sweep too early (block time {int(block_ts) * 1000} <= "
                        f"sweep {int(_reg_sw['sweep_ms'])},"
                        f"address {recipient_to_json(_u_sw.addr)})",
                        code="SWEEP_TOO_EARLY")
            if getattr(i, "auth", "secp") == "bls" and _u_sw is not None:
                _hr = recipient_to_json(_u_sw.addr)
                if not self._offline_acct_renew_ok(
                        tx, _hr, now_ms=int(block_ts) * 1000):
                    raise ChainError(
                        f"ledger execution rejected: renewal invalid or past its rollback deadline (block time "
                        f"{int(block_ts) * 1000}, address {_hr})",
                        code="RENEW_BAD")
            if i.decl is not None and i.decl.get("offline") and i.decl.get("nonce"):
                _nk = _decl_key(i.decl.get("addr"), i.decl["nonce"])
                if self._decl_nonce_used(i.decl.get("addr"), i.decl["nonce"]):
                    raise ChainError(
                        f"ledger execution rejected: duplicate offline ticket number ({_nk[:12]}..., tx "
                        f"{tx.txid.hex()[:12]}...) -- the same ticket redeemed twice",
                        code="DECL_REPLAY")
                self.used_decl_nonce[_nk] = _due0
            key = i.key
            if key in _seen_in:
                raise ChainError(
                    f"ledger execution rejected: duplicate input in one tx {key}"
                    f" (tx {tx.txid.hex()[:12]}...) -- looks like the mempool check was bypassed or a bad historical block",
                    code="DUP_INPUT")
            _seen_in.add(key)
            u = self.utxos.pop(key, None)
            if u is not None:
                self.spent.add(key)
                _a = recipient_to_json(u.addr)
                _in_by_acct[_a] = _in_by_acct.get(_a, 0) + int(u.amount)
            in_total += u.amount if u else 0
            _imp = self._xin_src(i)
            if u is not None and _imp:
                self.balance += u.amount
            elif u is None and _imp:
                self._missing_cci += 1
                if self._missing_cci <= 3:
                    self.log(f"[{self.chain_id}] ⚠ cross-chain input missing: "
                             f"{_imp}/{i.ref_txid.hex()[:12]}:{i.index} "
                             f"is not in the local UTXO set => its balance delta is not counted")
            elif u is None:
                raise ChainError(
                    f"ledger execution rejected: local input {i.key} is not in the UTXO set"
                    f" (tx {tx.txid.hex()[:12]}...) -- the ledger was pruned/tampered with, "
                    f"or a block was assembled bypassing validate_tx; continuing would mint out of thin air",
                    code="UTXO_NOT_FOUND")
        for idx, o in enumerate(tx.outputs):
            if o.dst != self.chain_id:
                self.balance -= o.amount
                continue
            _a = recipient_to_json(o.addr)
            _out_by_acct[_a] = _out_by_acct.get(_a, 0) + int(o.amount)
            u = UTXO(self.chain_id, tx.txid, idx, o.amount, o.addr, o.dst)
            if u.key() in self.utxo_slots:
                u.slot = self.utxo_slots[u.key()]
            else:
                u.slot = self.next_idx
                self.utxo_slots[u.key()] = u.slot
                self.next_idx += 1
            self.utxos[u.key()] = u
        if getattr(tx, "is_mint", False):
            self.balance += int((tx.auth or {}).get("payload", {}).get("amount", 0))
        elif getattr(tx, "is_burn", False):
            self.balance -= int((tx.auth or {}).get("payload", {}).get("amount", 0))
        self._record_account_events(tx, _in_by_acct, _out_by_acct)
        self.total_supply = self.balance


    @staticmethod
    def _acct_of(pubkey: bytes) -> str:
        return recipient_to_json(bytes(pubkey))

    def _owner_pubkey(self, u) -> bytes:
        if classify_recipient(u.addr) == "userid":
            if self.user_master is None:
                raise ChainError("this node has no user_master configured, cannot verify by userId")
            return derive_user_pub(self.user_master, bytes(u.addr).decode("utf-8"))
        return bytes(u.addr)

    def _verify_quote(self, i) -> bool:
        d = i.decl
        try:
            _pl = quote_payload(self.chain_id, d["addr"], int(d["amount"]),
                                bytes(d["nonce"] or b""),
                                int(d.get("b_ts") or 0),
                                str(d.get("remark") or ""))
        except (KeyError, TypeError, ValueError):
            return False
        _k = hashlib.sha256(_pl + bytes(d.get("b_sig") or b"")
                            + str(d.get("b_id") or "").encode("utf-8")).digest()
        if _k in self._quote_ok:
            return self._quote_ok[_k]
        import identity_bls as _IB
        _ok = bool(_IB.verify(self.bls_pub, str(d.get("b_id") or ""), _pl,
                              bytes(d.get("b_sig") or b"")))
        if len(self._quote_ok) > 4096:
            self._quote_ok.clear()
        self._quote_ok[_k] = _ok
        return _ok

    def _verify_bls(self, i) -> bool:
        _pl = i.decl_payload(self.chain_id)
        _k = hashlib.sha256(_pl + bytes(i.permit)
                            + str(i.decl.get("from_id") or "").encode("utf-8")
                            ).digest()
        if _k in self._bls_ok:
            return self._bls_ok[_k]
        _ok = bool(i.verify_declaration_bls(self.bls_pub, self.chain_id))
        if len(self._bls_ok) > 4096:
            self._bls_ok.clear()
        self._bls_ok[_k] = _ok
        return _ok

    def resolve_owner(self, name: str, pub_hex: str = "") -> bytes:
        _u = str(name).encode("utf-8")
        _p = b""
        try:
            _p = bytes.fromhex(str(pub_hex)) if pub_hex else b""
        except ValueError:
            _p = b""
        _owners = {bytes(u.addr) for u in self.utxos.values()}
        _known = set(self.acct_hist.keys())
        if recipient_to_json(_u) in _known or _u in _owners:
            return _u
        if _p and (recipient_to_json(_p) in _known or _p in _owners):
            return _p
        return _u or _p

    def _is_local(self, u) -> bool:
        return u.chain_id == self.chain_id and u.dst == self.chain_id

    def _utxos_by_account(self) -> dict:
        g = {}
        for u in self.utxos.values():
            g.setdefault(self._acct_of(u.addr), []).append(u)
        for v in g.values():
            v.sort(key=lambda u: (u.slot if u.slot is not None else 1 << 62,
                                  u.txid.hex(), u.index))
        return g

    def _evict_consolidation_conflicts(self, tx: Transaction) -> int:
        keys = {i.key for i in tx.inputs}
        if not keys:
            return 0
        drop = [t for t in self.mempool
                if str(getattr(t, "remark", "")).startswith("consolidate:")
                and any(i.key in keys for i in t.inputs)]
        for t in drop:
            self.mempool.remove(t)
            for k in self._tx_xout_keys(t):
                self.xout_pending.discard(k)
            for k, _s in self._tx_xin_pairs(t):
                self.xin_pending.discard(k)
            for _lf in self._tx_auth_leaves(t):
                self.used_auth_leaves.discard(_lf)
            self.log(f"[{self.chain_id}] stepping aside: cancelling consolidation tx {t.txid.hex()[:12]}..."
                     f" (its UTXO is used by the new tx {tx.txid.hex()[:12]}..., recomputed next block)")
        if drop and not self.mempool:
            self.mempool_since = None
        return len(drop)

    def _record_account_events(self, tx, in_by_acct, out_by_acct):
        accts = set(in_by_acct) | set(out_by_acct)
        if not accts:
            return
        h = len(self.blocks)
        _cross_in = any(self._xin_src(i) for i in tx.inputs)
        _cross_out = any(o.dst != self.chain_id for o in tx.outputs)
        _is_consol = str(getattr(tx, "remark", "")).startswith("consolidate:")
        for a in accts:
            i_amt = int(in_by_acct.get(a, 0))
            o_amt = int(out_by_acct.get(a, 0))
            d = o_amt - i_amt
            if i_amt == 0:
                kind = ("mint" if not tx.inputs
                        else ("cross_in" if _cross_in else "transfer_in"))
            elif o_amt == 0:
                kind = ("burn" if not tx.outputs
                        else ("cross_out" if _cross_out else "transfer_out"))
            elif d == 0:
                kind = "consolidate" if _is_consol else "transfer"
            else:
                kind = "transfer_in" if d > 0 else "transfer_out"
            cp = (next(iter(accts - {a}))
                  if kind.startswith("transfer") and len(accts) == 2 else None)
            lst = list(self.acct_hist.get(a) or ())
            lst.append({"height": h, "txid": tx.txid.hex(), "kind": kind,
                        "delta": d, "amount": abs(d) if d else i_amt,
                        "in": i_amt, "out": o_amt, "counterparty": cp,
                        "remark": tx.remark, "ts": int(tx.ts)})
            self.acct_hist[a] = lst[-int(self.acct_hist_keep):]

    def accounts(self, account=None, hist: int = 10) -> dict:
        with self._lock:
            groups = self._utxos_by_account()
            keys = set(groups) | set(self.acct_hist)
            if account:
                acct = str(account)
                if acct not in keys:
                    raise ChainError(f"account does not exist: {acct}", code="ACCOUNT_NOT_FOUND",
                                     http_status=404)
                keys = {acct}
            rows = []
            for a in keys:
                us = groups.get(a) or []
                rows.append({
                    "account": a,
                    "kind": "pubkey" if len(a) == 130 else "userid",
                    "balance": sum(int(u.amount) for u in us),
                    "utxo_count": len(us),
                    "local_utxo_count": sum(1 for u in us if self._is_local(u)),
                    "single": len(us) <= 1,
                    "utxo_id": (f"{us[0].txid.hex()}:{us[0].index}"
                                if len(us) == 1 else None),
                    "utxo": us[0].to_json() if len(us) == 1 else None,
                    "utxos": [u.to_json() for u in us],
                    "history": list(reversed(self.acct_hist.get(a) or ()))[
                        :max(0, int(hist))],
                })
            rows.sort(key=lambda r: (-r["balance"], r["account"]))
            return {"chain_id": self.chain_id, "height": len(self.blocks),
                    "utxo_count": len(self.utxos), "count": len(rows),
                    "single_utxo_all": all(r["single"] for r in rows),
                    "accounts": rows}

    def offline_expiry_limit(self) -> int:
        if self.offline_cycle_blocks <= 0:
            return 1 << 63
        return len(self.blocks) + int(self.offline_cycle_blocks)

    def now_ms(self) -> int:
        if self._fake_now_ms is not None:
            return int(self._fake_now_ms)
        return int(time.time() * 1000)

    def _cycle_path(self) -> str:
        return os.path.join(self.store.root, "offline_cycle.json")

    def _anchor_cycle_blocks(self):
        return

    def offline_acct_grace_blocks(self) -> int:
        return int(self.offline_cycle_blocks)

    def offline_rule(self, addr) -> dict:
        _p = parse_offline_addr(addr)
        _h = str(addr or "")
        _o = self.offline_accts.get(_h) if self.offline_accts else None
        if _p is None and _o is None:
            return None
        if _p is None:
            return self._legacy_offline_rule(_o)
        _n_ms = int(_p["n_ms"])
        _exp0 = int(_p["expiry_ms"])
        _swp0 = int(_p["sweep_ms"])
        _exp_ms, _swp_ms = _exp0, _swp0
        if _o is not None:
            if _o.get("expired"):
                try:
                    _exp_ms = min(_exp_ms,
                                  _expiry_ms_of_ymd(str(_o["expired"])))
                except ValueError:
                    pass
            if _o.get("grace_days") is not None:
                try:
                    _swp_ms = max(_swp_ms,
                                  _exp_ms + max(0, int(_o["grace_days"]))
                                  * 86400000)
                except (TypeError, ValueError):
                    pass
            _swp_ms = max(_swp_ms, _swp0)
        return {"main": _p["main"], "time_ymd": _p["time_ymd"],
                "n_days": _p["n_days"], "n_ms": _n_ms,
                "expiry_ms": _exp_ms, "sweep_ms": _swp_ms,
                "key_id": _p["key_id"],
                "grace_ms": _swp_ms - _exp_ms,
                "declared": _o is not None}

    def _legacy_offline_rule(self, reg: dict) -> dict:
        _exp = int(reg["expiry_ms"])
        _swp0 = int(reg["sweep_ms"])
        _swp = _swp0
        if reg.get("expired"):
            try:
                _exp = min(_exp, _expiry_ms_of_ymd(str(reg["expired"])))
            except ValueError:
                pass
        if reg.get("grace_days") is not None:
            try:
                _swp = max(_swp, _exp + max(0, int(reg["grace_days"]))
                           * 86400000)
            except (TypeError, ValueError):
                pass
        _swp = max(_swp, _swp0)
        return {"main": reg["main"], "time_ymd": reg.get("time"),
                "key_id": reg["key_id"],
                "expiry_ms": _exp,
                "sweep_ms": _swp,
                "expiry_height": int(reg.get("expiry_height") or 0),
                "sweep_height": int(reg.get("sweep_height") or 0),
                "grace_blocks": int(reg.get("grace_blocks") or 0),
                "declared": True}

    def chain_now_ms(self) -> int:
        if self.blocks:
            _ts = int(getattr(self.blocks[-1], "ts", 0) or 0)
            if _ts > 0:
                return _ts * 1000
        return self.now_ms()

    def _offline_due(self, rule: dict, which: str = "sweep",
                     now_ms: int = None) -> bool:
        _now = int(now_ms) if now_ms is not None else self.chain_now_ms()
        if which == "sweep":
            return _now > int(rule["sweep_ms"])
        return _now >= int(rule["expiry_ms"])

    def offline_cycle_ms(self) -> int:
        return int(self.offline_cycle_blocks * float(self.block_time_sec) * 1000)

    def _quota_path(self) -> str:
        return os.path.join(self.store.root, "offline_quota.json")

    def _quota_load(self):
        if self._offline_quota is not None:
            return
        _days = {}
        try:
            with open(self._quota_path(), encoding="utf-8") as f:
                _raw = json.load(f) or {}
            for _d, _m in (_raw.get("days") or {}).items():
                if isinstance(_m, dict):
                    _days[str(_d)] = {str(k): int(v) for k, v in _m.items()}
        except (OSError, ValueError, TypeError):
            _days = {}
        for _d in sorted(_days)[:-7]:
            _days.pop(_d, None)
        self._offline_quota = _days

    def _quota_save(self):
        os.makedirs(self.store.root, exist_ok=True)
        _p = self._quota_path()
        _tmp = _p + ".tmp"
        try:
            with open(_tmp, "w", encoding="utf-8") as f:
                json.dump({"days": self._offline_quota or {}}, f,
                          ensure_ascii=False, sort_keys=True)
            os.replace(_tmp, _p)
        except OSError as e:
            raise ChainError(
                f"cannot persist the offline quota state: {e} (the issuance counter must be durable, "
                f"otherwise a restart would bypass the daily limit)",
                code="DECL_KEY_QUOTA", http_status=503)

    def _quota_used(self, subject: str) -> int:
        self._quota_load()
        _day = time.strftime("%Y-%m-%d", time.gmtime())
        return int((self._offline_quota.get(_day) or {}).get(subject, 0))

    def _quota_consume(self, subject: str):
        self._quota_load()
        _day = time.strftime("%Y-%m-%d", time.gmtime())
        _m = self._offline_quota.setdefault(_day, {})
        _m[subject] = int(_m.get(subject, 0)) + 1
        self._quota_save()

    def offline_policy(self, addr=None) -> dict:
        _p = {"max_amount": self.offline_max_amount,
              "min_balance": self.offline_min_balance,
              "daily_limit": self.offline_daily_limit,
              "max_expiry_days": self.offline_max_expiry_days,
              "block_time_sec": self.block_time_sec,
              "expiry_limit_height": self.offline_expiry_limit()}
        if addr is not None:
            _a = bytes(addr)
            _bal = sum(int(u.amount) for u in self.utxos.values()
                       if bytes(u.addr) == _a)
            _subj = recipient_to_json(_a)
            _p.update({"balance": _bal,
                       "eligible": _bal >= self.offline_min_balance,
                       "today_used": self._quota_used(_subj)})
        return _p

    def _assert_offline_issue(self, addr, amount: int):
        _a = bytes(addr)
        if self.offline_max_amount > 0 and int(amount) > self.offline_max_amount:
            raise ChainError(
                f"offline single-tx amount over limit: {int(amount)} > {self.offline_max_amount}"
                f" (params.offline_max_amount; use an online ticket for large amounts)",
                code="DECL_AMOUNT_CAP", http_status=403)
        if self.offline_min_balance > 0:
            _bal = sum(int(u.amount) for u in self.utxos.values()
                       if bytes(u.addr) == _a)
            if _bal < self.offline_min_balance:
                raise ChainError(
                    f"offline key/ticket balance threshold not met: {recipient_to_json(_a)} "
                    f"balance {_bal} < {self.offline_min_balance}"
                    f" (params.offline_min_balance; offline keys are only issued once the balance qualifies)",
                    code="DECL_KEY_BALANCE", http_status=403)
        if self.offline_daily_limit > 0:
            _used = self._quota_used(recipient_to_json(_a))
            if _used >= self.offline_daily_limit:
                raise ChainError(
                    f"offline tickets for today are used up: {recipient_to_json(_a)} "
                    f"{_used}/{self.offline_daily_limit}"
                    f" (UTC calendar day, params.offline_daily_limit)",
                    code="DECL_KEY_QUOTA", http_status=403)

    @staticmethod
    def _load_offline_accts(raw, max_days=365) -> dict:
        out, errs = {}, []
        _items = (raw.items() if isinstance(raw, dict)
                  else [(str((e or {}).get("account") or ""), e) for e in raw])
        for _h, _v in _items:
            _h = str(_h or "").strip()
            if not _h:
                continue
            if not isinstance(_v, dict):
                errs.append(f"{_h}: each entry must be an object")
                continue
            _main = str(_v.get("main") or "").strip()
            _kid = str(_v.get("key_id") or "").strip()
            _prev = str(_v.get("prev") or "").strip()
            try:
                _exp = int(_v.get("expiry_height") or 0)
            except (TypeError, ValueError):
                _exp = 0
            _pa = parse_offline_addr(_h)
            if _pa is None:
                errs.append(f"{_h}: the offline account id must be an offline address "
                            f"userId~YYYYMMDD~N (derived handles like -off2 are not supported)")
                continue
            try:
                if not _main:
                    raise ValueError("main must not be empty")
                validate_user_id(_main)
            except ValueError as _e:
                errs.append(f"{_h}: invalid main ({_e})")
                continue
            if _pa["main"] != _main:
                errs.append(f"{_h}: the address subject is {_pa['main']!r}, which does not match main="
                            f"{_main!r} (an offline address can only live under its own subject)")
                continue
            if "expiry_height" in _v and _exp <= 0:
                errs.append(f"{_h}: expiry_height must be a positive number when given")
                continue
            try:
                from identity_bls import split_key_id
                _sub, _ymd, _e2 = split_key_id(_kid)
            except Exception as _e:
                _sub, _ymd, _e2 = _kid, None, str(_e)
            if _e2 or _sub != _h:
                errs.append(f"{_h}: the key_id subject must be the handle itself"
                            f" (`{_h}` or `{_h}-YYYYMMDD`)")
                continue
            out[_h] = {"main": _main, "expiry_height": _exp, "key_id": _kid,
                       "prev": _prev, "max_days": int(max_days)}
            _ex_ymd = str(_v.get("expired") or "").strip()
            if _ex_ymd:
                if (len(_ex_ymd) != 8 or not _ex_ymd.isdigit()
                        or not _ex_ymd.isascii()):
                    errs.append(f"{_h}: expired must be YYYYMMDD")
                    out.pop(_h, None)
                    continue
                try:
                    _expiry_ms_of_ymd(_ex_ymd)
                except ValueError:
                    errs.append(f"{_h}: expired is not a valid date ({_ex_ymd})")
                    out.pop(_h, None)
                    continue
                out[_h]["expired"] = _ex_ymd
            if _v.get("grace_days") is not None:
                try:
                    out[_h]["grace_days"] = max(0, int(_v["grace_days"]))
                except (TypeError, ValueError):
                    errs.append(f"{_h}: grace_days must be a non-negative integer")
                    out.pop(_h, None)
            if _v.get("grace_blocks") is not None:
                try:
                    out[_h]["grace_blocks"] = max(0, int(_v["grace_blocks"]))
                except (TypeError, ValueError):
                    errs.append(f"{_h}: grace_blocks must be an integer")
                    out.pop(_h, None)
        _child = {}
        for _h, _v in out.items():
            _p = _v.get("prev")
            if not _p:
                continue
            if _p not in out:
                errs.append(f"{_h}: prev={_p!r} is not in the registry")
                continue
            if out[_p]["main"] != _v["main"]:
                errs.append(f"{_h}: prev has a different main ({out[_p]['main']} != {_v['main']})")
                continue
            if _p in _child:
                errs.append(f"{_p}: multiple successors ({_child[_p]} / {_h}), the lineage cannot fork")
                continue
            _child[_p] = _h
        if errs:
            raise ChainError("invalid params.offline_accounts:\n  - " +
                             "\n  · ".join(errs), code="OFFLINE_ACCT_CFG",
                             http_status=500)
        return out

    def _offline_acct_ancestor(self, handle: str, subject: str) -> bool:
        _h = parse_offline_addr(handle)
        _s = parse_offline_addr(subject)
        if (_h and _s and _h["main"] == _s["main"]
                and _s["expiry_ms"] <= _h["expiry_ms"]):
            return True
        _seen, _cur = set(), str(handle or "")
        while _cur and _cur not in _seen:
            if _cur == subject:
                return True
            _seen.add(_cur)
            _cur = (self.offline_accts.get(_cur) or {}).get("prev") or ""
        return False

    def _offline_acct_successors(self, handle: str) -> list:
        out = []
        _h = parse_offline_addr(handle)
        if _h:
            _later = set()
            for _u in self.utxos.values():
                _a = recipient_to_json(_u.addr)
                _p = parse_offline_addr(_a)
                if (_p and _p["main"] == _h["main"]
                        and _p["expiry_ms"] > _h["expiry_ms"]):
                    _later.add((_p["expiry_ms"], _a))
            out = [_a for _, _a in sorted(_later)]
        _child = {v["prev"]: k for k, v in self.offline_accts.items() if v.get("prev")}
        _cur = str(handle or "")
        while _cur in _child:
            _cur = _child[_cur]
            if _cur not in out:
                out.append(_cur)
        return out

    def _subject_in_lineage(self, handle: str, subject: str) -> bool:
        return _subject_matches(handle, subject) or self._offline_acct_ancestor(
            handle, subject)

    def _offline_acct_self_spend(self, tx, handle: str) -> bool:
        return bool(tx.outputs) and all(
            o.dst == self.chain_id and recipient_to_json(o.addr) == handle
            for o in tx.outputs)

    def _offline_acct_to_main(self, tx, reg: dict) -> bool:
        return bool(reg) and bool(tx.outputs) and all(
            o.dst == self.chain_id and recipient_to_json(o.addr) == reg["main"]
            for o in tx.outputs)

    def _offline_acct_sweep_ok(self, tx, handle: str, now_ms: int = None) -> bool:
        _reg = self.offline_rule(handle)
        if not self._offline_acct_to_main(tx, _reg):
            return False
        return self._offline_due(_reg, "sweep", now_ms=now_ms)

    def _offline_acct_renew_target(self, tx, handle: str, reg: dict):
        if reg is None or not tx.outputs or len(tx.outputs) != 1:
            return None
        _o = tx.outputs[0]
        if _o.dst and _o.dst != self.chain_id:
            return None
        _cur = parse_offline_addr(handle)
        _tgt = parse_offline_addr(recipient_to_json(_o.addr))
        if _cur is None or _tgt is None:
            return None
        if (_tgt["main"] != _cur["main"]
                or int(_tgt["n_days"]) != int(_cur["n_days"])
                or int(_tgt["expiry_ms"]) <= int(_cur["expiry_ms"])
                or (int(_tgt["expiry_ms"]) - int(_cur["expiry_ms"]))
                % int(_cur["n_ms"]) != 0):
            return None
        return _tgt

    def _offline_acct_renew_ok(self, tx, handle: str, now_ms=None) -> bool:
        _reg = self.offline_rule(handle)
        if _reg is None or self._offline_acct_renew_target(tx, handle, _reg) is None:
            return False
        return not self._offline_due(_reg, "sweep", now_ms=now_ms)

    def offline_acct_status(self, handle: str = None) -> dict:
        _h = len(self.blocks)

        def _one(k, v):
            _frozen = self._offline_due(v, "expiry")
            _sweepable = self._offline_due(v, "sweep")
            _now_ms = self.chain_now_ms()
            return {"account": k, "main": v["main"],
                    "time_ymd": v.get("time_ymd"),
                    "n_days": v.get("n_days"),
                    "expiry_ms": int(v["expiry_ms"]),
                    "sweep_ms": int(v["sweep_ms"]),
                    "key_id": v["key_id"],
                    "frozen": _frozen,
                    "tickets_alive": not _sweepable,
                    "sweepable": _sweepable,
                    "expired": _sweepable,
                    "remaining_ms": max(0, int(v["expiry_ms"]) - _now_ms),
                    "offline_only": True,
                    "declared": bool(v.get("declared")),
                    "balance": sum(int(u.amount) for u in self.utxos.values()
                                   if recipient_to_json(u.addr) == k)}
        if handle is not None:
            _v = self.offline_rule(str(handle))
            return _one(str(handle), _v) if _v else None
        _all = self._live_offline_addrs()
        _iss = self._issued_load()
        _pending = [dict(v, account=k) for k, v in sorted(_iss.items())
                    if k not in _all]
        return {"count": len(_all), "height": _h,
                "cycle_blocks": int(self.offline_cycle_blocks),
                "accounts": [_one(k, v) for k, v in sorted(_all.items())],
                "pending_issue": _pending}

    def _issued_path(self) -> str:
        return os.path.join(self.store.root, "offline_issued.json")

    def _issued_load(self) -> dict:
        if self._issued is not None:
            return self._issued
        try:
            with open(self._issued_path(), encoding="utf-8") as f:
                _raw = json.load(f) or {}
            self._issued = {str(k): v for k, v in _raw.items()
                            if isinstance(v, dict)}
        except (OSError, ValueError, TypeError):
            self._issued = {}
        return self._issued

    def _issued_save(self):
        os.makedirs(self.store.root, exist_ok=True)
        _p = self._issued_path()
        _tmp = _p + ".tmp"
        with open(_tmp, "w", encoding="utf-8") as f:
            json.dump(self._issued or {}, f, ensure_ascii=False,
                      indent=2, sort_keys=True)
        try:
            os.chmod(_tmp, 0o600)
        except OSError:
            pass
        os.replace(_tmp, _p)

    def issue_offline_key(self, handle: str, expiry_height: int = None,
                          main: str = None, prev: str = None) -> dict:
        from identity_bls import (default_key_expiry, format_key_id,
                                  identity_priv, key_id_deadline_ms)
        _h = str(handle or "").strip()
        _p = parse_offline_addr(_h)
        _main = str(main or "").strip() or (_p["main"] if _p else "")
        _prev = str(prev or "").strip()
        if self.bls_master is None:
            raise ChainError("BLS is not enabled on this node (blspy missing), cannot issue offline keys",
                             code="BLS_UNAVAILABLE", http_status=503)
        if not _h or not _main or _h == _main:
            raise ChainError(
                "a valid offline address is required (e.g. bob~20270204~90), "
                "or handle + main (X generates the expiry date)",
                code="BAD_REQUEST", http_status=400)
        if _h in self.offline_accts:
            raise ChainError(
                f"offline account already exists: {_h} (to renew, use a new expiry date, e.g. "
                f"{offline_addr_of(_main)} -- the old account's balance is swept back to {_main} after it expires)",
                code="OFFLINE_ACCT_EXISTS", http_status=409)
        _is = self._issued_load().get(_h)
        if _is:
            raise ChainError(
                f"a key was already issued for this address on {_is.get('issued_at_iso')}"
                f" ({_is.get('key_id')}): no duplicate issuance per address, "
                f"to renew, use a new expiry date",
                code="OFFLINE_ACCT_EXISTS", http_status=409)
        if _p is not None:
            _kid = _h
            _exp_ms = int(_p["expiry_ms"])
            _ts_ms = self.now_ms()
            _cap_ymd = time.strftime(
                "%Y%m%d", time.gmtime((_ts_ms + int(_p["n_ms"])) / 1000))
            if _p["time_ymd"] > _cap_ymd:
                raise ChainError(
                    f"expiry {_p['time_ymd']} exceeds pool ts + N (upper bound "
                    f"{_cap_ymd}, N is fixed at 90 days). The validity of an offline address is set by X"
                    f"and may not exceed one N",
                    code="DECL_EXPIRY_RANGE", http_status=400)
            _priv = identity_priv(int(self.bls_master), _kid)
            self._issued_load()[_h] = {
                "key_id": _kid, "main": _main, "prev": _prev,
                "time_ymd": _p["time_ymd"], "n_days": _p["n_days"],
                "expiry_ms": _exp_ms, "sweep_ms": _p["sweep_ms"],
                "issued_at": int(time.time()),
                "issued_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                               time.gmtime())}
            self._issued_save()
            return {"ok": True, "account": _h, "main": _main,
                    "time_ymd": _p["time_ymd"],
                    "n_days": _p["n_days"],
                    "expiry_ms": _exp_ms,
                    "sweep_ms": _exp_ms + self.offline_cycle_ms(),
                    "key_id": _kid,
                    "identity_priv": bytes(_priv).hex(),
                    "config_entry": {_h: {"main": _main,
                                          "time": _p["time_ymd"],
                                          "n_days": _p["n_days"],
                                          "key_id": _kid,
                                          **({"prev": _prev} if _prev else {})}},
                    "note": "identity_priv is delivered only to the account owner; the expiry is set by X and"
                            "encoded in the address, so A and B each judge key validity with their own clock"}
        raise ChainError(
            f"the offline account id must be an offline address userId~YYYYMMDD~N: {_h!r}"
            f" (key_id = that address; renewing with a new address means a new key)",
            code="BAD_REQUEST", http_status=400)

    def _live_offline_addrs(self) -> dict:
        out = {}
        for _u in self.utxos.values():
            if not self._is_local(_u):
                continue
            _a = recipient_to_json(_u.addr)
            if _a in out:
                continue
            _r = self.offline_rule(_a)
            if _r is not None:
                out[_a] = _r
        for _a in self.offline_accts:
            if _a not in out:
                _r = self.offline_rule(_a)
                if _r is not None:
                    out[_a] = _r
        return out

    def reclaim_expired(self, max_txs: int = 8) -> dict:
        from model import recipient_from_json as _rfj
        done, skipped = [], []
        with self._lock:
            for _h, _reg in sorted(self._live_offline_addrs().items()):
                if len(done) >= int(max_txs):
                    break
                if not self._offline_due(_reg, "sweep"):
                    continue
                _us = sorted((u for u in self.utxos.values()
                              if recipient_to_json(u.addr) == _h and self._is_local(u)),
                             key=lambda u: (int(u.amount), u.txid.hex(), u.index))
                if not _us:
                    continue
                _busy = {i.key for _t in self.mempool for i in _t.inputs}
                _pend = [u for u in _us if u.key() in _busy]
                for _u in _pend:
                    done.append({"account": _h, "txid": None,
                                 "amount": int(_u.amount), "to": _reg["main"],
                                 "pending": True})
                _us = [u for u in _us if u.key() not in _busy]
                if not _us:
                    continue
                if self.user_master is None:
                    skipped.append({"account": _h, "error": "this node has no user_master"})
                    continue
                _priv = derive_user_priv(self.user_master, _h)
                _to = _rfj(_reg["main"])
                for _u in _us:
                    if len(done) >= int(max_txs):
                        break
                    try:
                        _it = self._decl_item(_u, _to, int(_u.amount), _priv,
                                              remark=f"reclaim:{_h}")
                        _tx = self._decl_tx([_it], f"offline-reclaim:{_h}")
                        _ti = next(i for i in _tx.inputs
                                   if bytes(i.signer_pubkey) == bytes(_u.addr))
                        _ti.decl = None
                        _ti.sign(_priv, _tx)
                        self._submit(_tx)
                        done.append({"account": _h, "txid": _tx.txid.hex(),
                                     "amount": int(_u.amount),
                                     "to": _reg["main"]})
                    except Exception as e:
                        skipped.append({"account": _h, "error": str(e),
                                        "code": getattr(e, "code", None)})
        if done or skipped:
            self.log(f"[{self.chain_id}] offline expiry sweep: scheduling {len(done)} txs"
                     f" ({len(skipped)} failed)")
        return {"ok": True, "scheduled": done, "skipped": skipped,
                "mempool": len(self.mempool)}

    def auto_reclaim(self) -> dict:
        with self._lock:
            h = len(self.blocks)
            if self._reclaim_at == h:
                return {"ok": True, "scheduled": [], "skipped": [], "reason": "done"}
            self._reclaim_at = h
            if not any(self._offline_due(v, "sweep")
                       for v in self._live_offline_addrs().values()):
                return {"ok": True, "scheduled": [], "skipped": [], "reason": "none"}
        return self.reclaim_expired()

    def build_offline_renew(self, handle, to_addr=None, ts=None) -> dict:
        from model import recipient_from_json as _rfj, permit_payload as _pp
        _h = (bytes(handle).decode("utf-8")
              if isinstance(handle, (bytes, bytearray))
              else str(handle or "")).strip()
        _cur = parse_offline_addr(_h)
        if _cur is None:
            raise ChainError(
                f"renewal only supports address-type offline pools (userId~YYYYMMDD~N): {_h!r}",
                code="RENEW_BAD_HANDLE", http_status=400)
        _nxt_ms = int(_cur["expiry_ms"]) + int(_cur["n_ms"])
        _ymd = time.strftime("%Y%m%d", time.gmtime(_nxt_ms / 1000 - 86400))
        _nxt = str(to_addr or offline_addr_of(
            _cur["main"], _ymd, int(_cur["n_days"])))
        with self._lock:
            _us = sorted((u for u in self.utxos.values()
                          if recipient_to_json(u.addr) == _h and self._is_local(u)),
                         key=lambda u: (int(u.amount), u.txid.hex(), u.index))
            if not _us:
                raise ChainError(f"offline pool {_h} has no renewable UTXO on this chain (balance 0)",
                                 code="NO_UTXO", http_status=409)
            if len(_us) > 1:
                self.auto_consolidate()
                raise ChainError(
                    f"offline pool {_h} holds {len(_us)} UTXOs; auto consolidation was triggered, retry shortly",
                    code="NEED_CONSOLIDATE", http_status=409, retryable=True)
            _u = _us[0]
            _credit = [u for u in self.utxos.values()
                       if recipient_to_json(u.addr) == _nxt
                       and self._is_local(u) and u.key() != _u.key()]
            if len(_credit) > 1:
                raise ChainError(
                    f"the target period {_nxt} holds {len(_credit)} UTXOs; consolidate first, then renew",
                    code="NEED_CONSOLIDATE", http_status=409)
            _ins = [TxIn(_u.txid, _u.index, self.chain_id, _u.addr, auth="bls")]
            _total = int(_u.amount)
            for _c in _credit:
                _ins.append(TxIn(_c.txid, _c.index, self.chain_id, _c.addr))
                _total += int(_c.amount)
            _tx = Transaction(
                _ins, [TxOut(_total, _rfj(_nxt), self.chain_id)],
                f"renew:{_h}->{_nxt}", None, chain_id=self.chain_id,
                ts=int(ts if ts is not None else time.time() * 1000))
            if self._offline_acct_renew_target(_tx, _h, _cur) is None:
                raise ChainError(
                    f"target address {_nxt!r} is not a valid next period: same userId, same N,"
                    f"advanced by whole periods to a later one (current period {_h})",
                    code="RENEW_BAD_TARGET", http_status=400)
            return {"ok": True, "handle": _h, "to": _nxt, "amount": _total,
                    "shape": f"{len(_tx.inputs)}in/{len(_tx.outputs)}out",
                    "tx": _tx.to_json(), "payload": _pp(_tx).hex(),
                    "note": "the user signs the payload with their own BLS identity key d(address), "
                            "then submits {tx, signature}; the chain verifies only with bls_pub"}

    def submit_offline_renew(self, tx_json, signature_hex) -> dict:
        from identity_bls import SIG_LEN as _SIGLEN
        try:
            _tx = Transaction.from_json(tx_json or {})
        except (KeyError, ValueError, TypeError) as _e:
            raise ChainError(f"invalid renewal transaction JSON: {_e}", code="BAD_JSON",
                             http_status=400)
        if not _tx.inputs or _tx.inputs[0].decl is not None:
            raise ChainError("a renewal transaction must be a whole-tx signature form (in[0] carries no declaration)",
                             code="BAD_JSON", http_status=400)
        if getattr(_tx.inputs[0], "auth", "secp") != "bls":
            raise ChainError("in[0].auth of a renewal transaction must be bls (user BLS signature)",
                             code="BAD_AUTH_KIND", http_status=400)
        try:
            _sig = bytes.fromhex(str(signature_hex or ""))
        except ValueError:
            raise ChainError("signature must be hex", code="BAD_JSON",
                             http_status=400)
        if len(_sig) != _SIGLEN:
            raise ChainError(f"a BLS signature must be {_SIGLEN} bytes (got {len(_sig)})",
                             code="BAD_SIGNATURE", http_status=400)
        _tx.inputs[0].permit = _sig
        r = self._submit(_tx)
        return {"ok": True, "txid": _tx.txid.hex(), "tx": _tx.to_json(),
                "shape": f"{len(_tx.inputs)}in/{len(_tx.outputs)}out",
                "mempool": r.get("mempool")}

    def _offline_key_id(self, subject: str) -> str:
        from identity_bls import (default_key_expiry, format_key_id,
                                  key_id_deadline_ms)
        _rule = self.offline_rule(subject)
        if _rule is not None:
            if self._offline_due(_rule, "expiry"):
                _nxt = (offline_addr_of(_rule["main"])
                        if _rule.get("time_ymd") else f"{subject}2")
                raise ChainError(
                    f"offline account expired, issuance stopped: {subject} (expiry "
                    f"{_rule.get('time_ymd') or _rule['expiry_ms']},"
                    f"current UTC {self.now_ms()}) --"
                    f"no new tickets are signed; tickets already signed and still held by B stay redeemable until "
                    f"{_rule['sweep_ms']} (expiry + buffer N), after which the balance is swept back to "
                    f"{_rule['main']}; to renew, move to the next period's address ({_nxt})",
                    code="OFFLINE_ACCT_EXPIRED", http_status=409)
            return str(_rule["key_id"])
        if self.offline_key_expiry:
            _kid = format_key_id(subject, self.offline_key_expiry)
            if int(time.time() * 1000) >= key_id_deadline_ms(_kid)[1]:
                raise ChainError(
                    f"the configured offline key expiry date has passed: {_kid}"
                    f"(params.offline_key_expiry={self.offline_key_expiry})",
                    code="DECL_KEY_EXPIRED", http_status=409)
            return _kid
        return format_key_id(subject, default_key_expiry(self.offline_key_days))

    def make_quote(self, to: bytes, amount: int, bts: int = None,
                   rand: int = None, remark: str = "") -> dict:
        if self.bls_master is None:
            raise ChainError("BLS is not enabled on this node (blspy missing), cannot issue quotes",
                             code="BLS_UNAVAILABLE", http_status=503)
        import identity_bls as _IB
        _to = bytes(to)
        _amt = int(amount)
        if not (0 < _amt < _AMT_MAX):
            raise ChainError(f"quote amount must satisfy 0 < amount < 2^64: {amount}",
                             code="BAD_AMOUNT", http_status=400)
        if self.offline_max_amount > 0 and _amt > self.offline_max_amount:
            raise ChainError(
                f"offline single-tx amount over limit: {_amt} > {self.offline_max_amount}"
                f" (params.offline_max_amount; use an online ticket for large amounts)",
                code="DECL_AMOUNT_CAP", http_status=403)
        _bts = int(bts if bts is not None else time.time() * 1000)
        _rand = int(rand if rand is not None
                    else (int.from_bytes(os.urandom(10), "big") | 1))
        _nonce = ticket_nonce(_rand, _bts)
        _bid = self._offline_key_id(recipient_to_json(_to))
        _pl = quote_payload(self.chain_id, _to, _amt, _nonce, _bts,
                            str(remark or ""))
        _sig = _IB.sign(int(self.bls_master), _bid, _pl)
        return {"chain_id": self.chain_id, "addr": _to, "amount": _amt,
                "bts": _bts, "rand": _rand, "r": _rand,
                "remark": str(remark or ""),
                "nonce": _nonce, "b_id": _bid, "b_sig": _sig,
                "b_payload_digest": hashlib.sha256(_pl).digest()}

    def quote_owner_ok(self, addr: bytes, b_id: str) -> bool:
        from identity_bls import split_key_id
        _subj, _ymd, _err = split_key_id(b_id)
        if _err or _ymd is None:
            return False
        return _subject_matches(recipient_to_json(addr), _subj)

    def quote_key_ok(self, b_id: str, bts: int = 0) -> bool:
        from identity_bls import key_id_deadline_ms
        if not b_id:
            return False
        try:
            _end = key_id_deadline_ms(b_id)[1]
        except ValueError:
            return False
        if int(time.time() * 1000) >= _end:
            return False
        return not (int(bts or 0) and int(bts) >= _end)

    def trust_anchor_status(self) -> dict:
        _s = self.trust_pin.status()
        _pinned = self.trust_pin.pub()
        _s["bls_pub_match"] = bool(_pinned and self.bls_pub
                                   and _pinned == bytes(self.bls_pub))
        _s["config_pinned"] = bool(self._trust_cfg)
        _s["enforced"] = bool(_pinned)
        if not _pinned:
            _s["how_to_pin"] = (
                "python3 trust_pin.py --data <data_root> set <96B P_pub>"
                " (take P_pub and the fingerprint from the key-issuance receipt, never from the node)")
        return _s

    def verify_quote(self, q: dict, claim_pub=None, pinned=None,
                     expect_addr=None, expect_amount=None,
                     payer=None) -> dict:
        import identity_bls as _IB
        _pin = self.trust_pin.pub()
        if _pin is None:
            raise ChainError(
                "the system BLS master public key P_pub is not pinned on this host, cannot verify σ_B: first use "
                "trust_pin.py --data <data_root> set <96B hex> to pin it from the **key-issuance receipt**"
                "(never take it from the node or a quote)",
                code="TRUST_ANCHOR_MISSING", http_status=409)
        for _who, _v in (("pinned_bls_pub", pinned), ("bls_pub", claim_pub)):
            if _v in (None, ""):
                continue
            try:
                _b = bytes.fromhex(str(_v))
            except ValueError:
                raise ChainError(f"{_who} must be 96B hex", code="BAD_REQUEST",
                                 http_status=400)
            if _b != _pin:
                raise ChainError(
                    f"{_who} does not match the local trust root ({fingerprint_of(_b)} != "
                    f"{fingerprint_of(_pin)}): the verify key may only come from the local pin;"
                    f"any key arriving with a request or a quote is only cross-checked",
                    code="TRUST_ANCHOR_MISMATCH", http_status=403)
        if not isinstance(q, dict):
            raise ChainError("quote must be an object", code="BAD_REQUEST", http_status=400)
        _to_raw = q.get("addr", q.get("to"))
        if _to_raw is None or q.get("amount") is None:
            raise ChainError("quote.addr / quote.amount required", code="BAD_REQUEST",
                             http_status=400)
        try:
            _to = (bytes(_to_raw) if isinstance(_to_raw, (bytes, bytearray))
                   else recipient_from_json(_to_raw))
            _amt = int(q.get("amount"))
            _nc_raw = q.get("nonce")
            _nc = (bytes(_nc_raw) if isinstance(_nc_raw, (bytes, bytearray))
                   else bytes.fromhex(str(_nc_raw or "")))
            _bts = int(q.get("bts", q.get("b_ts")) or 0)
            _bid = str(q.get("b_id") or "")
            _sig_raw = q.get("b_sig")
            _sig = (bytes(_sig_raw) if isinstance(_sig_raw, (bytes, bytearray))
                    else bytes.fromhex(str(_sig_raw or "")))
        except (TypeError, ValueError) as e:
            raise ChainError(f"invalid quote field: {e}", code="BAD_REQUEST",
                             http_status=400)
        _qchain = str(q.get("chain_id") or self.chain_id)
        _pl = quote_payload(_qchain, _to, _amt, _nc, _bts,
                            str(q.get("remark") or ""))
        checks = {"chain": _qchain == self.chain_id,
                  "sig": bool(_IB.verify(_pin, _bid, _pl, _sig)),
                  "owner": self.quote_owner_ok(_to, _bid),
                  "key": self.quote_key_ok(_bid, _bts),
                  "nonce": len(_nc) == 16,
                  "bts": False,
                  "amount": 0 < _amt < _AMT_MAX,
                  "expiry": (0 < _bts <= self.now_ms() + DECL_TS_SKEW_MS
                             and self.now_ms() < _bts + self.offline_cycle_ms()),
                  "policy": True}
        try:
            checks["bts"] = ticket_nonce_parts(_nc)[0] == _bts
        except ValueError:
            checks["bts"] = False
        if self.offline_max_amount > 0 and _amt > self.offline_max_amount:
            checks["policy"] = False
        if expect_addr is not None:
            checks["expect_addr"] = recipient_to_json(_to) == str(expect_addr)
        if expect_amount is not None:
            try:
                checks["expect_amount"] = int(expect_amount) == _amt
            except (TypeError, ValueError):
                checks["expect_amount"] = False
        _payer_cap = None
        if payer is not None:
            _p = str(payer)
            _preg = self.offline_rule(_p)
            if _preg is None:
                checks["payer"] = False
            else:
                _payer_cap = int(_preg["expiry_ms"])
                for _s in self._offline_acct_successors(_p):
                    _sr = self.offline_rule(_s)
                    if _sr is not None:
                        _payer_cap = max(_payer_cap, int(_sr["expiry_ms"]))
                checks["payer"] = (_preg is not None
                                   and not self._offline_due(_preg, "expiry"))
        bad = [k for k, v in checks.items() if not v]
        _ta = self.trust_pin.status()
        return {"ok": not bad, "verified": bool(checks["sig"]),
                "checks": checks, "mismatches": bad,
                "pub_source": "pin",
                "trust_anchor": {"fingerprint": _ta.get("fingerprint"),
                                 "pinned_at_iso": _ta.get("pinned_at_iso"),
                                 "source": _ta.get("source"),
                                 "bls_pub": _ta.get("bls_pub")},
                "chain_id": _qchain, "height": len(self.blocks),
                "payer_cap": _payer_cap,
                "quote_digest": hashlib.sha256(_pl).hexdigest(),
                "b_id": _bid,
                "note": "the verify key comes from the local pin; any bls_pub in a quote/request is only cross-checked"}

    def _decl_item(self, u, to: bytes, amount: int, priv: int,
                   ts: int = None, remark: str = "", offline: bool = False,
                   seq: int = None, bts: int = None) -> dict:
        _ts = int(ts if ts is not None else time.time() * 1000)
        _seq = None
        _nonce = None
        _bts = None
        _fid = ""
        _bid = ""
        _bsig = b""
        if offline:
            from identity_bls import sign as _bls_sign
            if self.bls_master is None:
                raise ChainError("BLS is not enabled on this node (blspy missing), "
                                 "cannot issue offline tickets", code="BLS_UNAVAILABLE",
                                 http_status=503)
            self._assert_offline_issue(u.addr, int(amount))
            _seq = (int(seq) if seq is not None
                    else int.from_bytes(os.urandom(10), "big") | 1)
            _bts = int(bts if bts is not None else time.time() * 1000)
            _nonce = ticket_nonce(_seq, _bts)
            _bid = self._offline_key_id(recipient_to_json(bytes(to)))
            _bpl = quote_payload(self.chain_id, bytes(to), int(amount),
                                 _nonce, _bts, str(remark or ""))
            _bsig = _bls_sign(int(self.bls_master), _bid, _bpl)
            _fid = self._offline_key_id(recipient_to_json(u.addr))
        _decl = {"ts": _ts, "addr": bytes(to), "amount": int(amount),
                 "remark": str(remark or ""),
                 "offline": bool(offline), "nonce": _nonce,
                 "from_id": _fid,
                 "b_id": _bid, "b_ts": (_bts or 0), "b_sig": _bsig}
        if offline:
            _decl.pop("ts", None)
        ti = TxIn(u.txid, u.index, u.chain_id, u.addr, decl=_decl)
        if offline:
            ti.sign_declaration_bls(int(self.bls_master), self.chain_id)
            if self.offline_daily_limit > 0:
                self._quota_consume(recipient_to_json(u.addr))
        else:
            ti.sign_declaration(int(priv), self.chain_id)
        _out = {"ref": u.txid.hex(), "input_index": u.index, "src": u.chain_id,
                "ts": _ts, "addr": bytes(to), "amount": int(amount),
                "remark": str(remark or ""),
                "offline": bool(offline),
                "nonce": (_nonce.hex() if _nonce else None),
                "rand": _seq, "seq": _seq, "ticket_time": _bts,
                "from_id": _fid,
                "b_id": _bid, "b_ts": (_bts or 0),
                "b_sig": (_bsig.hex() if _bsig else ""),
                "signature_kind": ("bls12-381" if offline else "secp256k1"),
                "signature": ti.permit}
        if offline:
            _out.pop("ts", None)
        return _out

    def _credit_item(self, u) -> dict:
        return {"ref": u.txid.hex(), "input_index": u.index, "src": u.chain_id}

    def utxo_of(self, addr: bytes):
        for u in self.utxos.values():
            if bytes(u.addr) == bytes(addr) and self._is_local(u):
                return u
        return None

    def _with_credit_inputs(self, items, reserved=None) -> list:
        items = list(items)
        have = {(it.get("src") or self.chain_id, str(it.get("ref") or ""),
                 int(it.get("input_index", 0))): True for it in items}
        reserved = reserved or {i.key for t in self.mempool for i in t.inputs}
        credits = []
        for it in list(items):
            if len(credits) + len(items) >= SXA.K_USPEND:
                break
            to = it.get("addr") or it.get("to")
            if to is None:
                continue
            u = self.utxo_of(to)
            if u is None:
                continue
            if (u.chain_id, u.txid.hex(), u.index) in have or u.key() in reserved:
                continue
            credits.append(self._credit_item(u))
            have[(u.chain_id, u.txid.hex(), u.index)] = True
        return items + credits

    def _plan_outputs(self, pairs) -> list:
        _di = next(((u, ti) for u, ti in pairs if ti.decl is not None), None)
        if _di is not None:
            u, ti = _di
            change = int(u.amount) - int(ti.decl["amount"])
            _bare = sum(int(bu.amount) for bu, bti in pairs if bti.decl is None)
            outs = [TxOut(int(ti.decl["amount"]) + _bare,
                          ti.decl["addr"], self.chain_id)]
            if change > 0:
                outs.append(TxOut(change, u.addr, self.chain_id))
            return outs
        total = sum(int(u.amount) for u, _ in pairs)
        return [TxOut(total, pairs[0][0].addr, self.chain_id)]

    def _pick_ticket_input(self, d, exclude=()):

        from identity_bls import split_key_id
        _fid = str(d.get("from_id") or "")
        _subj, _ymd, _err = split_key_id(_fid)
        if _err:
            raise ChainError(f"invalid offline ticket from_id: {_err}", code="DECL_KEY_FMT",
                             http_status=400)
        _amt = int(d.get("amount") or 0)
        _skip = set(exclude or ())
        reserved = {i.key for t in self.mempool for i in t.inputs} | _skip
        _pools = [_subj] + self._offline_acct_successors(_subj)
        _rank = {p: i for i, p in enumerate(_pools)}
        cands = [u for u in self.utxos.values()
                 if self._is_local(u) and u.key() not in reserved
                 and recipient_to_json(u.addr) in _rank]
        if not cands:
            raise ChainError(
                f"neither the payer account {_subj!r} nor any of its later periods has a spendable UTXO on this chain"
                f" (balance 0)",
                code="NO_UTXO", http_status=409)
        _tot = sum(int(u.amount) for u in cands)
        ok = [u for u in cands if int(u.amount) >= _amt]
        if ok:
            return min(ok, key=lambda u: (_rank[recipient_to_json(u.addr)],
                                          int(u.amount), u.txid.hex()))
        if _tot >= _amt:
            self.auto_consolidate()
            raise ChainError(
                f"payer account {_subj} holds {len(cands)} UTXOs (total {_tot}) but none of them "
                f"covers the ticket amount {_amt}; auto consolidation was triggered, retry", code="NEED_CONSOLIDATE",
                http_status=409, retryable=True)
        raise ChainError(
            f"payer account {_subj} has insufficient balance: total {_tot} < ticket {_amt}"
            f" ({len(cands)} coins) -- offline tickets do not lock funds; the balance was spent or was never enough",
            code="INSUFFICIENT", http_status=409)

    def _decl_tx(self, items, remark: str, auto_credit: bool = True,
                 ts: int = None) -> Transaction:
        if auto_credit:
            items = self._with_credit_inputs(items)
        ins, pairs = [], []
        _taken = []
        for d in items:
            _src = str(d.get("src") or self.chain_id)
            _off = bool(d.get("offline"))
            _is_spend = (d.get("addr") or d.get("to")) is not None
            _want = int(d.get("amount") or 0) if _is_spend else 0
            _raw = d.get("ref")
            _ref = ((bytes.fromhex(_raw) if isinstance(_raw, str) else bytes(_raw))
                    if _raw else None)
            _idx = int(d.get("input_index", d.get("index", 0)) or 0)
            if _ref is None and not _off:
                raise ChainError(
                    "an online declaration must give ref (the secp256k1 signature covers ref); "
                    "only offline tickets may omit inputs -- they bind to the payer account and "
                    "the from_id subject picks coins automatically on submission",
                    code="BAD_JSON", http_status=400)
            u = self.utxos.get((_src, _ref, _idx)) if _ref is not None else None
            if u is None and not _off:
                raise ChainError(
                    f"the UTXO referenced by the input does not exist or is already spent (replay key = source UTXO): "
                    f"{_src}/{(_ref or b'').hex()[:12]}…:{_idx}", code="UTXO_NOT_FOUND",
                    http_status=409)
            if _off and (u is None or int(u.amount) < _want):
                u = None
            if u is None:
                if not _off:
                    raise ChainError(
                        "an online declaration must give ref (the secp256k1 signature covers ref); "
                        "only offline tickets may omit inputs -- they bind to the payer account and "
                        "the from_id subject picks coins automatically on submission",
                        code="BAD_JSON", http_status=400)
                u = self._pick_ticket_input(d, exclude=_taken)
                _src, _ref, _idx = u.chain_id, u.txid, u.index
            _taken.append(u.key())
            if "sig" in d:
                raise ChainError(
                    "declaration fields were renamed: `sig` -> `signature` (at input level "
                    "`in[].sig` -> `in[].permit`); the old names are rejected outright to avoid ambiguity",
                    code="BAD_JSON", http_status=400)
            _owner = bytes(u.addr)
            if (d.get("addr") or d.get("to")) is None:
                ti = TxIn(_ref, _idx, _src, _owner)
            else:
                _to = bytes(d.get("addr") or d["to"])
                _amt = int(d["amount"])
                if not (0 < _amt <= int(u.amount)):
                    raise ChainError(
                        f"invalid declared amount: {_amt} (input {u.amount}; requires 0 < amount <= input)",
                        code="DECLARE_AMOUNT")
                classify_recipient(_to)
                if d.get("offline") and not d.get("nonce"):
                    raise ChainError(
                        "offline tickets must carry a nonce (= bts6||rand10, 16B): an offline ticket is not bound to a txid, "
                        "only the (payee, ticket number) pair prevents double redemption",
                        code="DECL_SEQ", http_status=400)
                if d.get("offline") and not str(d.get("from_id") or ""):
                    raise ChainError(
                        "offline tickets must carry from_id (signer userId / account handle): "
                        "the BLS verify key is derived from it", code="DECL_IDENTITY",
                        http_status=400)
                ti = TxIn(_ref, _idx, _src, _owner,
                          decl={"ts": int(d.get("ts") or d.get("b_ts") or 0),
                                "addr": _to,
                                "amount": _amt,
                                "remark": str(d.get("remark") or ""),
                                "offline": bool(d.get("offline")),
                                "nonce": (_hex32(d["nonce"])
                                          if d.get("nonce") else None),
                                "from_id": str(d.get("from_id") or ""),
                                "b_id": str(d.get("b_id") or ""),
                                "b_ts": int(d.get("b_ts") or 0),
                                "b_sig": (_hex32(d["b_sig"])
                                          if d.get("b_sig") else b"")})
                ti.permit = bytes(d.get("signature") or b"")
            ins.append(ti)
            pairs.append((u, ti))
        _rm = next((i.decl.get("remark") or "" for i in ins if i.decl is not None),
                   remark)
        return Transaction(ins, self._plan_outputs(pairs), _rm, None,
                           chain_id=self.chain_id,
                           ts=int(ts if ts is not None else time.time() * 1000))

    def submit_declarations(self, decls, remark: str = "") -> dict:
        if not decls:
            raise ChainError("declaration list is empty", code="BAD_REQUEST", http_status=400)
        with self._lock:
            tx = self._decl_tx(decls, remark or "declare")
            r = self._submit(tx)
            return {"ok": True, "txid": tx.txid.hex(), "tx": tx.to_json(),
                    "shape": f"{len(tx.inputs)}in/{len(tx.outputs)}out",
                    "mempool": r.get("mempool"),
                    "decls": [{"ref": i.ref_txid.hex(), "input_index": i.index,
                               "src": i.src_chain,
                               "ts": int(i.decl.get("ts") or 0),
                               "addr": recipient_to_json(i.decl["addr"]),
                               "amount": int(i.decl["amount"]),
                               "remark": i.decl.get("remark") or "",
                               "offline": bool(i.decl.get("offline")),
                               "from_id": i.decl.get("from_id") or "",
                               "b_id": i.decl.get("b_id") or "",
                               "b_ts": int(i.decl.get("b_ts") or 0),
                               "b_sig": (i.decl["b_sig"].hex()
                                         if i.decl.get("b_sig") else ""),
                               "signature_kind": ("bls12-381"
                                            if i.decl.get("offline")
                                            else "secp256k1"),
                               "nonce": (i.decl["nonce"].hex()
                                         if i.decl.get("nonce") else None),
                               **_ticket_parts_json(i.decl.get("nonce")),
                               "signature": i.permit.hex(),
                               "signed": bool(i.permit)}
                              for i in tx.inputs if i.decl is not None],
                    "replay_keys": [f"{i.src_chain}:{i.ref_txid.hex()}:{i.index}"
                                    for i in tx.inputs]}

    def transfer_batch(self, src_priv: int, src_pub: bytes,
                       outs: list, remark: str = "batch") -> dict:
        if not isinstance(outs, list) or not outs:
            raise ChainError("to must be a non-empty array", code="BAD_JSON", http_status=400)
        _items = []
        for _i, _o in enumerate(outs):
            try:
                _addr, _amt = bytes(_o["addr"]), int(_o["amount"])
            except (KeyError, TypeError, ValueError) as e:
                raise ChainError(f"to[{_i}] requires addr and an integer amount: {e}",
                                 code="BAD_JSON", http_status=400)
            if _amt <= 0:
                raise ChainError(f"to[{_i}] amount must be a positive integer",
                                 code="BAD_AMOUNT", http_status=400)
            _items.append((_addr, _amt))
        with self._lock:
            _local = [u for u in self.utxos.values()
                      if bytes(u.addr) == src_pub and self._is_local(u)]
            if not _local:
                raise ChainError("account has no spendable UTXO (balance 0)",
                                 code="NO_UTXO", http_status=409)
            _busy_user = {i.key for _t in self.mempool
                          if not str(getattr(_t, "remark", "")
                                     ).startswith("consolidate:")
                          for i in _t.inputs}
            if any(u.key() in _busy_user for u in _local):
                raise ChainError(
                    "this account already has a pending tx (its ledger UTXO is reserved), "
                    "wait for the next block before submitting a batch",
                    code="MEMPOOL_CONFLICT", http_status=409, retryable=True)
            _total = sum(int(u.amount) for u in _local)
            _need = sum(_amt for _, _amt in _items)
            if _need > _total:
                raise ChainError(f"batch total {_need} > balance {_total}",
                                 code="INSUFFICIENT", http_status=409)
            _snap = self._snapshot_state()
            _results = []
            try:
                for _i, (_addr, _amt) in enumerate(_items):
                    _results.append(self.transfer(
                        src_priv, src_pub, _addr, _amt,
                        remark=f"{remark}:{_i}"))
            except Exception:
                self._restore_state(_snap)
                raise
            return {"ok": True, "mode": "batch", "count": len(_results),
                    "total": _need,
                    "txs": [{"addr": recipient_to_json(_a), "amount": _amt,
                             "txid": _r["txid"], "shape": _r["shape"]}
                            for (_a, _amt), _r in zip(_items, _results)]}

    def transfer(self, src_priv: int, src_pub: bytes, to_pub: bytes,
                 amount: int, remark: str = "", ref: str = "",
                 offline: bool = False, permit_mode: str = "full") -> dict:
        src_pub, to_pub = bytes(src_pub), bytes(to_pub)
        a_src, a_dst = self._acct_of(src_pub), self._acct_of(to_pub)
        try:
            amount = int(amount)
        except (TypeError, ValueError):
            raise ChainError(f"transfer amount must be an integer: {amount!r}", code="BAD_AMOUNT")
        if amount <= 0:
            raise ChainError(f"transfer amount must be a positive integer: {amount}", code="BAD_AMOUNT")
        if amount >= _AMT_MAX:
            raise ChainError(f"transfer amount must be < 2^64: {amount}", code="AMT_RANGE")
        if a_src == a_dst:
            raise ChainError("sender and receiver are the same account (nothing to transfer)", code="SELF_TRANSFER")
        with self._lock:
            src_local = [u for u in self.utxos.values()
                         if bytes(u.addr) == src_pub and self._is_local(u)]
            src_all = [u for u in self.utxos.values() if bytes(u.addr) == src_pub]
            _busy = {i.key for _t in self.mempool for i in _t.inputs}
            _busy_user = {i.key for _t in self.mempool
                          if not str(getattr(_t, "remark", "")
                                     ).startswith("consolidate:")
                          for i in _t.inputs}
            _free = [u for u in src_local if u.key() not in _busy_user]
            _virtual = None
            if not _free and src_local and not ref:
                for _t in reversed(self.mempool):
                    for _k, _o in enumerate(_t.outputs):
                        if (_o.dst == self.chain_id
                                and bytes(_o.addr) == src_pub
                                and int(_o.amount) > 0
                                and (self.chain_id, _t.txid, _k) not in _busy):
                            _virtual = UTXO(self.chain_id, _t.txid, _k,
                                            int(_o.amount), src_pub,
                                            self.chain_id)
                            break
                    if _virtual:
                        break
                if _virtual is None:
                    raise ChainError(
                        "this account's UTXO is reserved by a pending tx, "
                        "and no usable change output is left in the pool",
                        code="MEMPOOL_CONFLICT", http_status=409, retryable=True)
                src_local = [_virtual]
                src_all = [_virtual]
            elif not ref:
                src_local = _free
            if not src_local:
                if src_all:
                    raise ChainError(
                        f"account {a_src} only holds **cross-chain imported** UTXOs (CCI): a cross-chain tx is strictly "
                        f"1in/1out and cannot merge with B's UTXO. First land it as an in-chain UTXO with a 1in/1out "
                        f"tx, then transfer", code="NEED_CLAIM", http_status=409,
                        retryable=True)
                raise ChainError(f"account {a_src} has no spendable UTXO (balance 0)",
                                 code="NO_UTXO", http_status=409)
            src_total = sum(int(u.amount) for u in src_all)
            if src_total < amount:
                raise ChainError(f"insufficient balance: {a_src} balance {src_total} < transfer {amount}",
                                 code="INSUFFICIENT", http_status=409)
            if ref:
                _want = str(ref).lower().strip()
                _hit = [u for u in src_local if u.txid.hex() == _want]
                if not _hit:
                    raise ChainError(
                        f"the declared UTXO does not belong to {a_src}: ref={_want[:16]}..."
                        f" (current UTXOs of that account: "
                        f"{[u.txid.hex()[:16] + '…' for u in src_local]})",
                        code="REF_NOT_FOUND", http_status=404)
                src_local = _hit
            src_u = max(src_local, key=lambda u: (int(u.amount), u.txid.hex()))
            if int(src_u.amount) < amount:
                if ref:
                    raise ChainError(
                        f"the declared UTXO amount is insufficient: {int(src_u.amount)} < {amount}"
                        f"(ref={str(ref)[:16]}...)", code="REF_TOO_SMALL",
                        http_status=409)
                self.auto_consolidate()
                raise ChainError(
                    f"account {a_src} holds {len(src_local)} in-chain UTXOs, none of which covers "
                    f"{amount}; auto consolidation was triggered, retry shortly", code="NEED_CONSOLIDATE",
                    http_status=409, retryable=True)

            _vk = _virtual.key() if _virtual is not None else None
            if _vk is not None:
                self.utxos[_vk] = _virtual
            try:
                items = [self._decl_item(src_u, to_pub, amount, src_priv,
                                         remark=remark, offline=offline)]
                change = int(src_u.amount) - amount
                _full = (str(permit_mode) == "full") and not offline
                tx = self._decl_tx(items, remark, auto_credit=True)
                if _full:
                    _ti = next(i for i in tx.inputs
                               if bytes(i.signer_pubkey) == src_pub)
                    _ti.decl = None
                    _ti.sign(src_priv, tx)
                r = self._submit(tx)
            finally:
                if _vk is not None:
                    self.utxos.pop(_vk, None)
            _dst_in = next((i for i in tx.inputs
                            if bytes(i.signer_pubkey) == to_pub), None)
            dst_before = (int(self.utxos[_dst_in.key].amount) if _dst_in else 0)
            dst_after = dst_before + amount
            _oi = next((k for k, o in enumerate(tx.outputs)
                        if bytes(o.addr) == to_pub and int(o.amount) == dst_after),
                       0)
            _from_oi = next((k for k, o in enumerate(tx.outputs)
                             if bytes(o.addr) == src_pub and int(o.amount) == change),
                            None)
            return {
                "ok": True, "txid": tx.txid.hex(), "tx": tx.to_json(),
                "shape": f"{len(tx.inputs)}in/{len(tx.outputs)}out",
                "mempool": r.get("mempool"),
                "permit_kind": ("full-tx" if _full else "declaration"),
                "decls": [] if _full else [{"ref": it["ref"], "input_index": it["input_index"],
                           "src": it["src"],
                           "ts": (it.get("ts") or it.get("b_ts") or 0),
                           "addr": recipient_to_json(it.get("addr") or it["to"]),
                           "amount": it["amount"],
                           "remark": it.get("remark", ""),
                           "offline": bool(it.get("offline")),
                           "from_id": it.get("from_id") or "",
                           "b_id": it.get("b_id") or "",
                           "b_ts": it.get("b_ts") or 0,
                           "b_sig": it.get("b_sig") or "",
                           "signature_kind": ("bls12-381" if it.get("offline")
                                        else "secp256k1"),
                           "nonce": it.get("nonce"), "seq": it.get("seq"),
                           "ticket_time": it.get("ticket_time"),
                           "signature": it["signature"].hex(),
                           "signed": bool(it["signature"])} for it in items],
                "replay_key": src_u.txid.hex(),
                "from": {"account": a_src, "balance_before": src_total,
                         "balance_after": src_total - amount,
                         "utxo_before": src_u.to_json(),
                         "utxo_after": ({"txid": tx.txid.hex(),
                                         "index": _from_oi, "amount": change}
                                        if change > 0 else None),
                         "change": change,
                         "utxo_count_after": len(src_all) - 1 + (1 if change > 0 else 0)},
                "to": {"account": a_dst, "balance_before": dst_before,
                       "balance_after": dst_after,
                       "utxo_before": (self.utxos[_dst_in.key].to_json()
                                       if _dst_in is not None else None),
                       "merged": _dst_in is not None,
                       "utxo_after": {"txid": tx.txid.hex(), "index": _oi,
                                      "amount": dst_after}},
            }

    @staticmethod
    def _is_cco_split(tx) -> bool:
        return str(getattr(tx, "remark", "")).startswith("cco-split:")

    def _check_cco_split(self, tx) -> None:
        _su = self.utxos.get(tx.inputs[0].key)
        if _su is None:
            raise ChainError("the split tx's input UTXO is missing or already spent",
                             code="UTXO_NOT_FOUND", http_status=409)
        if _su.addr is None or bytes(_su.addr) == b"":
            raise ChainError("the split tx's input has no owner", code="BAD_AMOUNT")
        if tx.inputs[0].permit:
            raise ChainError(
                "a pre-split **needs no signature** (both outputs return to the owner with unchanged amounts, symmetric to consolidation):"
                "a self-split carrying a signature is always rejected, to avoid confusion with a whole-tx signed transfer",
                code="SPLIT_SIGNED")
        _sender = bytes(_su.addr)
        if len(tx.inputs) != 1 or len(tx.outputs) != 2:
            raise ChainError(
                f"a pre-split must be 1in/2out (got {len(tx.inputs)}in/{len(tx.outputs)}out)",
                code="SHAPE_INPUTS")
        for _o in tx.outputs:
            if bytes(_o.addr) != _sender or _o.dst != self.chain_id:
                raise ChainError(
                    "both outputs of a pre-split must return to the **sender itself** and be on this chain",
                    code="SELF_DECLARE")
        _sum = int(tx.outputs[0].amount) + int(tx.outputs[1].amount)
        if _sum != int(_su.amount):
            raise ChainError(
                f"a pre-split must preserve the amount: {int(_su.amount)} != "
                f"{int(tx.outputs[0].amount)}+{int(tx.outputs[1].amount)}",
                code="DECL_OUTPUT_MISMATCH")

    def _check_cco_pair(self, split, cco) -> None:
        self.validate_tx(split, allow_self_split=True)
        self._check_cco_split(split)
        if len(cco.inputs) != 1:
            raise ChainError(
                f"a cross-chain output must be 1in (got {len(cco.inputs)})", code="SHAPE_1IN")
        _ci = cco.inputs[0]
        if (_ci.ref_txid != split.txid or int(_ci.index) != 0
                or str(_ci.src_chain or self.chain_id) != self.chain_id):
            raise ChainError(
                "a cross-chain output must spend **out[0] of the split tx** (the exported coin): "
                f"expected ({split.txid.hex()[:12]}..., 0), "
                f"got ({_ci.ref_txid.hex()[:12]}..., {_ci.index})",
                code="REF_NOT_FOUND", http_status=400)
        if len(cco.outputs) != 1 or cco.outputs[0].dst == self.chain_id:
            raise ChainError(
                "a cross-chain output must be 1out with dst != this chain (the exported amount is strictly one-to-one)",
                code="SHAPE_1OUT")
        if int(cco.outputs[0].amount) != int(split.outputs[0].amount):
            raise ChainError(
                f"the cross-chain output amount must equal the pre-split coin: "
                f"{int(cco.outputs[0].amount)} != {int(split.outputs[0].amount)}",
                code="DECL_AMOUNT")
        _snap = self._snapshot_state()
        try:
            self._execute(split, int(time.time()))
            self.validate_tx(cco)
        finally:
            self._restore_state(_snap)

    @staticmethod
    def _addr_arg(s):
        if isinstance(s, (bytes, bytearray)):
            return bytes(s)
        _s = str(s or "").strip()
        _h = _s[2:] if _s.lower().startswith("0x") else _s
        try:
            _b = bytes.fromhex(_h)
        except ValueError:
            _b = b""
        return _b if len(_b) == 65 else _s.encode()

    def build_cco_plan(self, account, amount, dst, to=None, remark="cco",
                       priv=None) -> dict:
        from model import permit_payload as _pp
        with self._lock:
            if str(dst or "") == str(self.chain_id):
                raise ChainError("dst is this chain => this is an intra-chain transfer, use /transfer",
                                 code="BAD_JSON", http_status=400)
            _addr = self._addr_arg(account)
            _us = [u for u in self.utxos.values()
                   if bytes(u.addr) == _addr and self._is_local(u)]
            if not _us:
                raise ChainError(
                    f"account {recipient_to_json(_addr)!r} has no exportable UTXO on this chain"
                    f" (balance 0)", code="NO_UTXO", http_status=409)
            if len(_us) > 1:
                self.auto_consolidate()
                raise ChainError(
                    f"account {recipient_to_json(_addr)!r} holds {len(_us)} UTXOs; "
                    f"consolidation was triggered, retry shortly", code="NEED_CONSOLIDATE",
                    http_status=409, retryable=True)
            _u = _us[0]
            _amt = int(amount)
            if _amt <= 0 or _amt > int(_u.amount):
                raise ChainError(
                    f"invalid export amount: {_amt} (the UTXO holds {int(_u.amount)}, "
                    f"requires 0 < amount <= {int(_u.amount)})",
                    code="INSUFFICIENT", http_status=409)
            _to = self._addr_arg(to) if to else _addr
            _ts0 = int(self.now_ms())
            _pid = os.urandom(8).hex()
            if _amt == int(_u.amount):
                def _b1(ts):
                    return Transaction(
                        [TxIn(_u.txid, _u.index, self.chain_id, _addr)],
                        [TxOut(_amt, _to, str(dst))], f"cco-out:{_pid}", None,
                        chain_id=self.chain_id, ts=int(ts))
                _cco, _tries = self.grind_xout(_b1, ts0=_ts0)
                if priv is not None:
                    _cco.sign_inputs(priv)
                    return self._submit_cco_package(_cco, _cco, pair_id=_pid) | {
                        "mode": "single"}
                return {"ok": True, "mode": "single", "pair_id": _pid,
                        "cco": {"tx": _cco.to_json(),
                                "payload": _pp(_cco).hex()},
                        "amount": _amt, "dst": str(dst),
                        "utxo": _u.to_json(),
                        "note": "a single 1in/1out tx (full export, no split needed); "
                                "sign payload with a 64B whole-tx signature, then submit"}
            _bal = int(_u.amount) - _amt
            _split = Transaction(
                [TxIn(_u.txid, _u.index, self.chain_id, _addr)],
                [TxOut(_amt, _addr, self.chain_id),
                 TxOut(_bal, _addr, self.chain_id)],
                f"cco-split:{_pid}", None,
                chain_id=self.chain_id, ts=_ts0)

            def _b2(ts):
                return Transaction(
                    [TxIn(_split.txid, 0, self.chain_id, _addr)],
                    [TxOut(_amt, _to, str(dst))], f"cco-out:{_pid}", None,
                    chain_id=self.chain_id, ts=int(ts))
            _cco, _tries = self.grind_xout(_b2, ts0=_ts0 + 1)
            if priv is not None:
                _cco.sign_inputs(priv)
                return self._submit_cco_package(_split, _cco, pair_id=_pid) | {
                    "mode": "pair"}
            return {
                "ok": True, "mode": "pair", "pair_id": _pid,
                "split": {"tx": _split.to_json(), "unsigned": True,
                          "payload": None},
                "cco": {"tx": _cco.to_json(), "payload": _pp(_cco).hex()},
                "amount": _amt, "change": _bal, "dst": str(dst),
                "utxo": _u.to_json(),
                "sign": ["cco"],
                "note": "only **cco** needs a signature (its 60-byte payload exports the coin off this chain); "
                        "split is a signature-free split, submit it with the bundle. "
                        "cco's input references split's txid, so both must land in the same block",
            }

    def submit_cco_plan(self, split_json, cco_json, cco_sig,
                        pair_id: str = None) -> dict:
        _split = Transaction.from_json(split_json) if split_json else None
        _cco = Transaction.from_json(cco_json) if cco_json else None
        if _cco is None:
            raise ChainError("missing cco transaction", code="BAD_JSON", http_status=400)
        try:
            _sig = bytes.fromhex(str(cco_sig or ""))
        except ValueError:
            raise ChainError("signature must be hex", code="BAD_JSON", http_status=400)
        if not _sig:
            raise ChainError("missing the cco signature (this is the only tx that needs one)",
                             code="BAD_JSON", http_status=400)
        _cco.inputs[0].permit = _sig
        if _split is None:
            return self._submit_cco_package(_cco, _cco, pair_id=pair_id) | {
                "mode": "single"}
        _split.inputs[0].permit = b""
        _split.inputs[0].decl = None
        return self._submit_cco_package(_split, _cco, pair_id=pair_id) | {
            "mode": "pair"}

    def _submit_cco_package(self, split, cco, pair_id: str = None) -> dict:
        _pid = pair_id or ("cco:" + split.txid.hex()[:16])
        _single = split is cco or split.txid == cco.txid
        with self._lock:
            if _single:
                if not str(getattr(cco, "remark", "")).startswith("cco-out:"):
                    cco.remark = f"cco-out:{_pid}"
                    cco.txid = cco.compute_txid()
                self.validate_tx(cco)
            else:
                if not self._is_cco_split(split):
                    split.remark = f"cco-split:{_pid}"
                if not str(getattr(cco, "remark", "")).startswith("cco-out:"):
                    cco.remark = f"cco-out:{_pid}"
                    cco.txid = cco.compute_txid()
                self._check_cco_pair(split, cco)
            _taken = {i.key for _t in self.mempool for i in _t.inputs}
            for _tx in (split, cco):
                for _i in _tx.inputs:
                    if _i.key in _taken:
                        raise ChainError(
                            f"this UTXO is reserved by another pending tx"
                            f"({_i.ref_txid.hex()[:12]}…:{_i.index})",
                            code="MEMPOOL_CONFLICT", http_status=409,
                            retryable=True)
            self.mempool.append(split)
            if not _single:
                self.mempool.append(cco)
            if not _single:
                self._tx_group_of[split.txid.hex()] = _pid
                self._tx_group_of[cco.txid.hex()] = _pid
                self._tx_group_need[_pid] = 2
            self.mempool_since = time.time()
            self.log(f"[{self.chain_id}] CCO bundle admitted to the mempool {_pid}: "
                     f"split {split.txid.hex()[:12]}... -> export "
                     f"{int(cco.outputs[0].amount)} -> {cco.outputs[0].dst}")
            return {"ok": True, "pair_id": _pid,
                    "split": split.txid.hex(), "cco": cco.txid.hex(),
                    "amount": int(cco.outputs[0].amount),
                    "dst": cco.outputs[0].dst}

    def _submit_chain_pair(self, tx1, tx2, pair_id: str = None) -> dict:
        _pid = pair_id or ("chaintx:" + tx1.txid.hex()[:16])
        with self._lock:
            self.validate_tx(tx1)
            _hit = [(str(i.src_chain or self.chain_id), i.ref_txid, int(i.index))
                    for i in tx2.inputs]
            if not any(_rt == tx1.txid and 0 <= _ix < len(tx1.outputs)
                       for _s, _rt, _ix in _hit):
                raise ChainError(
                    "the second tx of a chained transfer must spend the output of the first (the change coin); "
                    f"tx1={tx1.txid.hex()[:12]}... has {len(tx1.outputs)} outputs",
                    code="REF_NOT_FOUND", http_status=400)
            if any(_s != self.chain_id for _s, _rt, _ix in _hit):
                raise ChainError("an in-chain tx chain may only reference **this chain's** outputs (use CCO for cross-chain)",
                                 code="DECL_CROSS", http_status=400)
            _snap = self._snapshot_state()
            try:
                self._execute(tx1, int(time.time()))
                self.validate_tx(tx2)
            finally:
                self._restore_state(_snap)
            _taken = {i.key for _t in self.mempool for i in _t.inputs}
            for _tx in (tx1, tx2):
                for _i in _tx.inputs:
                    if _i.key in _taken:
                        raise ChainError(
                            f"this UTXO is reserved by another pending tx"
                            f"({_i.ref_txid.hex()[:12]}…:{_i.index})",
                            code="MEMPOOL_CONFLICT", http_status=409,
                            retryable=True)
            self.mempool.append(tx1)
            self.mempool.append(tx2)
            self.mempool_since = time.time()
            self.log(f"[{self.chain_id}] in-chain tx chain admitted to the mempool {_pid}: "
                     f"{tx1.txid.hex()[:12]}... -> {tx2.txid.hex()[:12]}…")
            return {"ok": True, "group_id": _pid, "mode": "chain",
                    "txs": [tx1.txid.hex(), tx2.txid.hex()],
                    "amounts": [int(o.amount) for o in tx1.outputs + tx2.outputs]}

    def _pair_cci_consolidate(self, cci):
        from model import permit_payload as _pp
        if not any(self._xin_src(i) for i in cci.inputs):
            return None
        _outs = [o for o in cci.outputs
                 if o.dst == self.chain_id and int(o.amount) > 0]
        if len(_outs) != 1:
            return None
        _o = _outs[0]
        _addr = bytes(_o.addr)
        _olds = [u for u in self.utxos.values()
                 if bytes(u.addr) == _addr and self._is_local(u)]
        if len(_olds) != 1:
            return None
        _old = _olds[0]
        if _old.key() in {i.key for i in cci.inputs}:
            return None
        _pid = os.urandom(8).hex()
        _cons = Transaction(
            [TxIn(_old.txid, _old.index, self.chain_id, _addr),
             TxIn(cci.txid, 0, self.chain_id, _addr)],
            [TxOut(int(_old.amount) + int(_o.amount), _addr, self.chain_id)],
            f"consolidate:cci:{_pid}", None,
            chain_id=self.chain_id, ts=int(self.now_ms()) + 1)
        _snap = self._snapshot_state()
        try:
            self._execute(cci, int(time.time()))
            self.validate_tx(_cons)
        except Exception as e:
            self._restore_state(_snap)
            self.log(f"[{self.chain_id}] CCI pair consolidation skipped ({e}), "
                     f"left to the end-of-block closure fallback")
            return None
        finally:
            self._restore_state(_snap)
        self.mempool.append(_cons)
        self._tx_group_of[cci.txid.hex()] = _pid
        self._tx_group_of[_cons.txid.hex()] = _pid
        self._tx_group_need[_pid] = 2
        self._tx_group_seq[cci.txid.hex()] = 0
        self._tx_group_seq[_cons.txid.hex()] = 1
        self.log(f"[{self.chain_id}] CCI pair {_pid}: landing "
                 f"{int(_o.amount)} + old {int(_old.amount)} -> one consolidated coin"
                 f"({_cons.txid.hex()[:12]}...)")
        return {"pair_id": _pid, "cci": cci.txid.hex(),
                "consolidate": _cons.txid.hex(),
                "amount": int(_old.amount) + int(_o.amount)}

    def _repair_broken_pairs(self):
        if not self._tx_group_of:
            return
        _bad = set()
        _alive = {}
        for _t in self.mempool:
            _p = self._tx_group_of.get(_t.txid.hex())
            if _p:
                _alive[_p] = _alive.get(_p, 0) + 1
        for _t in self.mempool:
            _pid0 = self._tx_group_of.get(_t.txid.hex())
            if not _pid0:
                continue
            if _alive.get(_pid0, 0) < self._tx_group_need.get(_pid0, 2):
                _bad.add(_t.txid.hex())
                continue
            _seq0 = self._tx_group_seq.get(_t.txid.hex(), 0)
            if _seq0 != 1:
                continue
            _ahead = {(self.chain_id, _x.txid, _i)
                      for _x in self.mempool
                      if self._tx_group_of.get(_x.txid.hex()) == _pid0
                      and self._tx_group_seq.get(_x.txid.hex(), 9) < _seq0
                      for _i in range(len(_x.outputs))}
            if any(i.key not in self.utxos
                   and (str(i.src_chain or self.chain_id), i.ref_txid, int(i.index))
                       not in _ahead
                   for i in _t.inputs):
                _bad.add(_t.txid.hex())
        if not _bad:
            return
        for _txid in _bad:
            _pid = self._tx_group_of.pop(_txid, None)
            self._tx_group_seq.pop(_txid, None)
            _t = next((x for x in self.mempool if x.txid.hex() == _txid), None)
            if _t is not None:
                self.mempool.remove(_t)
                for k in self._tx_xout_keys(_t):
                    self.xout_pending.discard(k)
                for k, _s in self._tx_xin_pairs(_t):
                    self.xin_pending.discard(k)
                for _lf in self._tx_auth_leaves(_t):
                    self.used_auth_leaves.discard(_lf)
            for _k, _v in list(self._tx_group_of.items()):
                if _v == _pid:
                    self._tx_group_of.pop(_k, None)
                    self._tx_group_seq.pop(_k, None)
            self.log(f"[{self.chain_id}] pair self-heal: dropping the invalid successor "
                     f"{_txid[:12]}... ({_pid}); the first tx lands on its own")

    def _order_by_inputs(self, txs):
        if not txs:
            return txs
        out, pending = [], list(txs)
        for _ in range(len(txs) + 1):
            _moved = False
            _prov = {(self.chain_id, _x.txid, _i)
                     for _x in out for _i in range(len(_x.outputs))}
            for _t in list(pending):
                if all(i.key in self.utxos or i.key in _prov for i in _t.inputs):
                    out.append(_t)
                    pending.remove(_t)
                    _moved = True
            if not _moved:
                break
        if pending:
            self.log(f"[{self.chain_id}] deferring {len(pending)} txs to the next block: "
                     f"inputs not available yet ({[t.txid.hex()[:8] for t in pending]})"
                     f"-- waiting for their providers to land first")
        return out

    def _prioritize(self, txs):
        def _rank(tx):
            if tx.txid.hex() in self._tx_group_of:
                return 0
            if any(self._xin_src(i) for i in tx.inputs):
                return 1
            return 2
        return sorted(txs, key=_rank)

    def _defer_into_paired(self, txs):
        _busy = {bytes(self.utxos[i.key].addr)
                 for _t in txs if _t.txid.hex() in self._tx_group_of
                 for i in _t.inputs if i.key in self.utxos}
        if not _busy:
            return txs
        out, deferred = [], []
        for _t in txs:
            if _t.txid.hex() in self._tx_group_of:
                out.append(_t)
                continue
            if any(o.dst == self.chain_id and bytes(o.addr) in _busy
                   for o in _t.outputs):
                deferred.append(_t)
                continue
            out.append(_t)
        if deferred:
            self.log(f"[{self.chain_id}] deferring {len(deferred)} txs to the next block: "
                     f"the payee address is held by a paired CCO transaction"
                     f"({[t.txid.hex()[:8] for t in deferred]})")
        return out

    def _group_paired_txs(self, txs):
        if not self._tx_group_of:
            return txs
        _need = dict(self._tx_group_need)
        by_pair, others = {}, []
        for t in txs:
            _pid = self._tx_group_of.get(t.txid.hex())
            if _pid:
                by_pair.setdefault(_pid, []).append(t)
            else:
                others.append(t)
        out, deferred = list(others), []
        for _pid, grp in by_pair.items():
            _n_need = _need.get(_pid) or len(grp)
            if len(grp) != _n_need:
                deferred.append(_pid)
                continue
            grp.sort(key=lambda x: self._tx_group_seq.get(x.txid.hex(), 9))
            out.extend(grp)
        if deferred:
            self.log(f"[{self.chain_id}] CCO bundle incomplete, whole group deferred: {deferred}")
        return out

    def _check_shape_and_conservation(self, tx, has_cco: bool):
        has_in, has_out = len(tx.inputs) > 0, len(tx.outputs) > 0
        if has_in and has_out:
            _cci = any(self._xin_src(i) for i in tx.inputs)
            if has_cco or _cci:
                if len(tx.inputs) != SXA.K_IN:
                    raise ChainError(
                        f"a cross-chain tx must be {SXA.K_IN}_in (CCI/CCO are strictly one-to-one; "
                        f"got {len(tx.inputs)})", code="SHAPE_1IN")
                if len(tx.outputs) != SXA.K_OUT:
                    raise ChainError(
                        f"a cross-chain tx must be {SXA.K_OUT}_out (CCI/CCO are strictly one-to-one; "
                        f"got {len(tx.outputs)})", code="SHAPE_1OUT")
                if _cci and any(not self._xin_src(i)
                                for i in tx.inputs):
                    raise ChainError(
                        "a cross-chain input (CCI) and an in-chain input must not share a tx (the circuit claim step "
                        "xin_en=1 => all us slots are 0)")
                _o = tx.outputs[0]
                _u = self.utxos.get(tx.inputs[0].key)
                _in_amt = _u.amount if _u is not None else 0
                if _o.amount != _in_amt:
                    raise ChainError(
                        f"a cross-chain tx must preserve the amount: in {_in_amt} != out {_o.amount}"
                        f" (CCI import == minted, CCO burned == exported)")
                if _cci and _o.dst != self.chain_id:
                    raise ChainError("the CCI output must be a UTXO on this chain (pass-through is forbidden)")
                if has_cco and self._xin_src(tx.inputs[0]):
                    raise ChainError("the CCO input must be a UTXO on this chain (pass-through is forbidden)")
            else:
                if len(tx.inputs) > SXA.K_USPEND:
                    raise ChainError(
                        f"an in-chain tx allows at most {SXA.K_USPEND}_in (circuit K_USPEND; "
                        f"got {len(tx.inputs)})")
                if len(tx.outputs) > SXA.K_UCREATE:
                    raise ChainError(
                        f"an in-chain tx allows at most {SXA.K_UCREATE}_out (circuit K_UCREATE; "
                        f"got {len(tx.outputs)})")
        if (not has_in or not has_out) and not tx.auth:
            raise ChainError("mint/burn transactions must carry an authorization (and it must already be on the y chain)")
        if tx.auth:
            p = tx.auth.get("payload", {})
            if p.get("chain_id") != self.chain_id:
                raise ChainError("authorization chain id mismatch")
            try:
                _exp = int(p.get("expiry_height", 0))
            except (TypeError, ValueError):
                raise ChainError("invalid authorization expiry_height (not an integer)")
            if not (len(self.blocks) < _exp):
                raise ChainError(
                    f"authorization expired: next block height {len(self.blocks)} >= "
                    f"expiry_height {_exp} (expired authorizations cannot enter a block)")
            _cap = self._auth_expiry_cap()
            if _exp - len(self.blocks) > _cap:
                raise ChainError(
                    f"authorization expiry_height too far: {_exp} - block height {len(self.blocks)} = "
                    f"{_exp - len(self.blocks)} > window {_cap} (requires "
                    f"expiry_height <= block height + {_cap}; expiry is a **block height**, not a timestamp)",
                    code="AUTH_EXPIRY_TOO_FAR")
            if has_in and has_out:
                raise ChainError(
                    "a non-mint/burn tx must not carry an authorization (inputs plus outputs plus auth)"
                    "-- the circuit would treat it as an extra value source while the chain layer ignores it; the two would diverge")
            _is_mint, _is_burn = (not has_in), (not has_out)
            _op = str(p.get("op", "")).lower()
            if _is_mint and _op != "mint":
                raise ChainError(
                    f"authorization op={p.get('op')!r} does not match a mint tx shape (expected 'mint'; "
                    f"circuit constraint auth_op == 1 + auth_burn is unsatisfiable)", code="AUTH_OP")
            if _is_burn and _op not in ("burn", "redeem"):
                raise ChainError(
                    f"authorization op={p.get('op')!r} does not match a burn tx shape (expected 'burn'/'redeem'; "
                    f"circuit constraint auth_op == 1 + auth_burn is unsatisfiable)", code="AUTH_OP")
            _auth_amt = int(p.get("amount", 0))
            _aleaf = fq_to_hex(auth_hash_of(tx.auth)).lower()
            if _aleaf not in self._auth_on_y_ok:
                try:
                    _aq = self._y_query_fast("/auth", {"hash": _aleaf})
                except Exception as _ae:
                    raise ChainError(f"failed to fetch auth SPV: {str(_ae)[:80]}",
                                     code="AUTH_SPV_UNAVAIL", http_status=503)
                if not (isinstance(_aq, dict) and _aq.get("exists")):
                    raise ChainError(
                        "authorization is not on the y chain yet (status=%s) => cannot enter the mempool: "
                        "retry once y includes it (one block cycle)"
                        % (_aq.get("status") if isinstance(_aq, dict) else "?"),
                        code="AUTH_NOT_ON_Y", http_status=503)
                self._auth_on_y_ok.add(_aleaf)

            if _is_mint:
                if len(tx.outputs) != 1:
                    raise ChainError(
                        f"a mint tx must have exactly 1 output (circuit uc_en_1..n is always 0): "
                        f"got {len(tx.outputs)} => split it into several mint txs")
                if int(tx.outputs[0].amount) != _auth_amt:
                    raise ChainError(
                        f"mint amount does not match the y authorization: output {tx.outputs[0].amount} "
                        f"!= authorized {_auth_amt}")
            else:
                if len(tx.inputs) != 1:
                    raise ChainError(
                        f"a burn tx must have exactly 1 input (circuit us_en_1..n is always 0): "
                        f"got {len(tx.inputs)} => split it into several burn txs")
                _u0 = self.utxos.get(tx.inputs[0].key)
                _in_amt = int(_u0.amount) if _u0 else 0
                if _in_amt != _auth_amt:
                    raise ChainError(
                        f"burn amount does not match the y authorization: input {_in_amt} != authorized {_auth_amt}")
            _leaf = auth_hash_of(tx.auth)
            if _leaf in self.auth_seen:
                raise ChainError(
                    f"authorization already used (leaf hash {hex(int(_leaf))}) -- one authorization"
                    f"can only be referenced by one tx (replay)", code="AUTH_REPLAY")
            if _leaf in self.used_auth_leaves:
                raise ChainError(
                    f"authorization is reserved by another tx on this chain (leaf hash {hex(int(_leaf))}) -- "
                    f"one authorization can only be referenced by one tx", code="DUP_AUTH")
            if p.get("nonce") is None:
                raise ChainError(
                    "the mint/burn authorization has no nonce (the 5th element of auth_hash; "
                    "authorizations signed by y always carry one)",
                    code="AUTH_NONCE_MISSING", http_status=400)
            tx.is_mint = _is_mint
            tx.is_burn = _is_burn

        if has_in and has_out:
            in_sum = sum(self.utxos[i.key].amount for i in tx.inputs)
            out_sum = sum(o.amount for o in tx.outputs)
            if in_sum != out_sum:
                raise ChainError(f"value not conserved in={in_sum} out={out_sum}", code="NOT_CONSERVED")

        if any(t.txid == tx.txid for t in self.mempool) or \
           any(t.txid == tx.txid for b in self.blocks for t in b.txs):
            raise ChainError("duplicate txid", code="DUPLICATE_TX")

    def _check_out_cross_keys(self, tx) -> bool:
        for o in tx.outputs:
            if not o.dst:
                raise ChainError("output dst (destination chain) must not be empty")
            classify_recipient(o.addr)
        own_out = self._tx_xout_keys(tx)
        own_in = self._tx_xin_keys(tx)
        if len(set(own_out)) != len(own_out):
            raise ChainError("duplicate cross-chain address: the same cross-chain output address appears twice in one tx")
        if len(set(own_in)) != len(own_in):
            raise ChainError("duplicate cross-chain address: the same cross-chain input address appears twice in one tx")
        used_out = self.xout_seen | self.xout_pending
        for k in own_out:
            if k in used_out:
                raise ChainError("duplicate cross-chain address (a cross-chain output address cannot be created twice)")
        self.assert_xout_slots_free(own_out)
        used_in = set(self.xin_seen) | self.xin_pending
        for k in own_in:
            if k in used_in:
                raise ChainError("duplicate cross-chain address (a cross-chain output cannot be consumed twice)",
                                 code="CCO_CONSUMED")

        has_cco = any(o.dst and o.dst != self.chain_id for o in tx.outputs)
        if has_cco:
            for i in tx.inputs:
                u = self.utxos.get(i.key)
                if u is not None and u.chain_id != self.chain_id:
                    raise ChainError(
                        "pass-through is forbidden: a cross-chain input (CCI) and a cross-chain output (CCO) must not share a tx"
                        "(the CCI must land as a local UTXO first)")

        for _o in tx.outputs:
            if not isinstance(_o.amount, int) or _o.amount <= 0:
                raise ChainError(f"output amount must be a positive integer: {_o.amount!r}")
            if _o.amount >= _AMT_MAX:
                raise ChainError(f"output amount must be < 2^64: {_o.amount}",
                                 code="AMT_RANGE")
        if tx.auth:
            _a = tx.auth.get("payload", {}).get("amount")
            if not isinstance(_a, int) or _a <= 0:
                raise ChainError(f"authorized amount must be a positive integer: {_a!r}")
            if _a >= _AMT_MAX:
                raise ChainError(f"authorized amount must be < 2^64: {_a}",
                                 code="AMT_RANGE")
        return has_cco

    def _assert_block_size(self, blk):
        _n = len(blk.txs)
        if _n > MAX_TXS_PER_BLOCK:
            raise ChainError(
                f"after closure the block has {_n} txs > circuit limit {MAX_TXS_PER_BLOCK}"
                f" (=2^{SXA.TXDEPTH}): this block cannot be proven", code="BLOCK_TOO_LARGE")
        _cap = 1 << SXA.DEPTH
        if self.next_idx > _cap:
            raise ChainError(
                f"after closure the UTXO sequence slot is out of range: next_idx {self.next_idx} > "
                f"2^{SXA.DEPTH} (uc_slot is {SXA.DEPTH} bits; this block cannot be proven)",
                code="UTXO_SLOT_EXHAUSTED")

    def _close_multi_utxo(self, blk) -> list:
        from model import tx_tree_root_sparse
        added, _skip = [], set()
        _paired = {i.key for _t in self.mempool
                   if _t.txid.hex() in self._tx_group_of for i in _t.inputs}
        for _ in range(64):
            _grp = {}
            for _u in self.utxos.values():
                if self._is_local(_u):
                    _grp.setdefault(bytes(_u.addr), []).append(_u)
            _multi = {a: us for a, us in _grp.items()
                      if len(us) > 1 and a not in _skip}
            if not _multi:
                break
            a, _us = max(_multi.items(), key=lambda kv: len(kv[1]))
            _us.sort(key=lambda u: (int(u.amount), u.txid.hex(), u.index))
            _reserved = {i.key for _t in self.mempool for i in _t.inputs}
            _free = [u for u in _us if u.key() not in _paired]
            if len(_free) < 2:
                _skip.add(a)
                continue
            _unres = [u for u in _free if u.key() not in _reserved]
            _pick = _unres if len(_unres) >= 2 else _free
            x, y = _pick[0], _pick[1]
            _clash = {x.key(), y.key()} & _reserved
            if _clash:
                for _t in list(self.mempool):
                    if any(i.key in _clash for i in _t.inputs):
                        self.mempool.remove(_t)
                        self.log(f"[{self.chain_id}] stepping aside: dropping {_t.txid.hex()[:12]}..."
                                 f" (its UTXO was merged by the in-block closure, so the tx is void)")
            _tx = self._decl_tx([self._credit_item(x), self._credit_item(y)],
                                f"consolidate:{self._acct_of(a)}",
                                ts=int(blk.ts) * 1000)
            self.validate_tx(_tx)
            self._execute(_tx, blk.ts)
            blk.txs.append(_tx)
            added.append(_tx)
            self.log(f"[{self.chain_id}] h{blk.height} in-block closure: {self._acct_of(a)} "
                     f"merging {int(x.amount)}+{int(y.amount)}"
                     f"({_tx.txid.hex()[:12]}...)")
        else:
            raise ChainError(
                f"cannot converge to one UTXO per address within the block: {len(added)} consolidations still leave several",
                code="UTXO_SLOT_EXHAUSTED")
        if added:
            blk.txroot = tx_tree_root_sparse([t.txid.hex() for t in blk.txs])
        return added

    def consolidate(self, max_txs: int = 8) -> dict:
        done, skipped = [], []
        with self._lock:
            reserved = {i.key for t in self.mempool for i in t.inputs}
            for acct, us in self._utxos_by_account().items():
                if len(done) >= int(max_txs):
                    break
                _reg0 = self.offline_rule(acct)
                if _reg0 is not None and self._offline_due(_reg0, "expiry"):
                    continue
                free = [u for u in us
                        if u.key() not in reserved and self._is_local(u)]
                if len(free) < 2:
                    continue
                free.sort(key=lambda u: (int(u.amount), u.txid.hex(), u.index))
                a, b = free[0], free[1]
                total = int(a.amount) + int(b.amount)
                items = [self._credit_item(a), self._credit_item(b)]
                try:
                    tx = self._decl_tx(items, f"consolidate:{acct}")
                    self._submit(tx)
                except Exception as e:
                    skipped.append({"account": acct, "error": str(e),
                                    "code": getattr(e, "code", None)})
                    continue
                reserved.update(i.key for i in tx.inputs)
                done.append({"account": acct, "txid": tx.txid.hex(), "amount": total,
                             "inputs": [a.to_json(), b.to_json()]})
            if done or skipped:
                self.log(f"[{self.chain_id}] consolidation: scheduling {len(done)} txs"
                         f" ({len(skipped)} failed)")
            return {"ok": True, "scheduled": done, "skipped": skipped,
                    "mempool": len(self.mempool)}

    def auto_consolidate(self) -> dict:
        with self._lock:
            h = len(self.blocks)
            if self._consolidate_at == h:
                return {"ok": True, "scheduled": [], "skipped": [], "reason": "done"}
            self._consolidate_at = h
            if not any(len([u for u in v if self._is_local(u)]) > 1
                       for v in self._utxos_by_account().values()):
                return {"ok": True, "scheduled": [], "skipped": [],
                        "reason": "single"}
        return self.consolidate()

    def _snapshot_state(self) -> dict:
        return {
            "utxos": dict(self.utxos), "spent": set(self.spent),
            "utxo_slots": dict(self.utxo_slots),
            "xout_seen": set(self.xout_seen), "xin_seen": dict(self.xin_seen),
            "auth_seen": set(self.auth_seen),
            "used_auth_leaves": set(self.used_auth_leaves),
            "xout_pending": set(self.xout_pending),
            "xin_pending": set(self.xin_pending),
            "balance": self.balance, "supply": self.total_supply,
            "next_idx": self.next_idx, "n_blocks": len(self.blocks),
            "mempool": list(self.mempool), "since": self.mempool_since,
            "imported": list(self.imported),
            "txid_index": dict(self.txid_index),
            "pending_cco": set(self._pending_cco),
            "cco_pairs": dict(self._tx_group_of),
            "pair_seq": dict(self._tx_group_seq),
            "pair_need": dict(self._tx_group_need),
            "acct_hist": {k: list(v) for k, v in self.acct_hist.items()},
            "used_decl_nonce": dict(self.used_decl_nonce),
        }

    def _restore_state(self, s: dict):
        self.utxos = dict(s["utxos"])
        self.spent = set(s["spent"])
        self.utxo_slots = dict(s["utxo_slots"])
        self.xout_seen = set(s["xout_seen"])
        self.xin_seen = dict(s["xin_seen"])
        self.auth_seen = set(s.get("auth_seen") or ())
        self.xout_pending = set(s["xout_pending"])
        self.xin_pending = set(s["xin_pending"])
        self.balance, self.total_supply = s["balance"], s["supply"]
        self.next_idx = s["next_idx"]
        del self.blocks[s["n_blocks"]:]
        self.mempool = list(s["mempool"])
        self.mempool_since = s["since"]
        self.used_auth_leaves = set(s.get("used_auth_leaves") or ())
        self.imported = list(s["imported"])
        self.txid_index = dict(s["txid_index"])
        self._pending_cco = set(s["pending_cco"])
        self._tx_group_of = dict(s.get("cco_pairs") or {})
        self._tx_group_seq = dict(s.get("pair_seq") or {})
        self._tx_group_need = dict(s.get("pair_need") or {})
        self.acct_hist = {k: list(v) for k, v in (s.get("acct_hist") or {}).items()}
        self.used_decl_nonce = dict(s.get("used_decl_nonce") or {})

    def _witness(self):
        return {"utxos": ["|".join([k[0], k[1].hex(), str(k[2])])
                          for k in self.utxos.keys()]}

    def _utxo_tree(self):
        leaves = {}
        for u in self.utxos.values():
            if u.chain_id == self.chain_id and u.dst == self.chain_id:
                k = SXA.utxo_key_of(fq_bytes(u.txid), u.index, u.amount)
                leaves[u.slot] = k
        return SXA.build_tree_sparse(leaves, SXA.DEPTH)

    def pending_y_heights(self) -> list:
        tip = len(self.blocks) - 1
        lo = int(self.submitted_height) + 1
        return list(range(lo, tip + 1)) if tip >= lo else []

    def _y_accepted(self, res, blk=None) -> bool:
        if not res:
            return False
        if not (res.get("accepted") is True
                or res.get("code") == "ALREADY_SUBMITTED"):
            return False
        if blk is not None and not self._y_verify_light(blk):
            self.log(f"[{self.chain_id}] h{getattr(blk, 'height', -1)} "
                     f"y has included the block but y's light verification failed; not advancing the submit checkpoint")
            return False
        return True

    def _y_verify_light(self, blk) -> bool:
        try:
            pub_ins = getattr(blk, "proof", None)
            if not pub_ins or "public_inputs" not in pub_ins:
                self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: no proof")
                return False
            _pub_ins = pub_ins["public_inputs"]

            if _pub_ins.get("chain_id") != fq_to_hex(chain_elem(self.chain_id)):
                self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: chain mismatch")
                return False
            if _pub_ins.get("txroot") != blk.txroot:
                self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: txroot mismatch")
                return False
            _tree_y = slot_hex(_pub_ins.get("tree_y") or "")
            if _tree_y != 0:
                _mk = getattr(blk, "mark", None)
                if not _mk or not (isinstance(_mk, str) and len(_mk) == HASH_HEX_LEN):
                    self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: a CCI block's mark must be {HASH_HEX_LEN}-hex")
                    return False
            else:
                if slot_hex(_pub_ins.get("v") or "0") not in (2, 3):
                    self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: a non-CCI block's v must be 2/3")
                    return False
            if int(blk.height) != self.submitted_height + 1:
                self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: heights are not contiguous"
                         f" (expected h{self.submitted_height + 1})")
                return False
            _h = int(blk.height)
            if 0 < _h < len(self.blocks) and self.blocks[_h - 1].hash.hex() != blk.prev_hex:
                self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: prev mismatch")
                return False
            if self.tee and getattr(blk, "tee", None):
                try:
                    _bh = mark_digest(self.chain_id, blk.height, blk.prev_hex,
                                      blk.txroot, int(blk.ts),
                                      getattr(blk, "mark", None))
                    import bls_multisig as _MS
                    if not _MS.verify_registered(
                            (self.tee.get("bls_pubkeys") or {}),
                            (blk.tee or {}).get("signers"), _bh,
                            bytes.fromhex(blk.tee["multisig"]),
                            int(self.tee.get("t") or 3)):
                        self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: invalid TEE multisig")
                        return False
                except Exception as _e:
                    self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: TEE verification error ({_e})")
                    return False
            _auths = getattr(blk, "auths", None) or []
            if _auths:
                _mint = _burn = 0
                for a in _auths:
                    p = a.get("payload") or {}
                    if str(p.get("chain_id")) != self.chain_id:
                        self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: authorization chain id mismatch")
                        return False
                    try:
                        if not (int(blk.height) < int(p.get("expiry_height", 0))):
                            self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: authorization expired")
                            return False
                    except (TypeError, ValueError):
                        self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: invalid expiry")
                        return False
                    try:
                        _amt = int(p.get("amount", 0))
                    except (TypeError, ValueError):
                        _amt = -1
                    if p.get("op") == "mint":
                        _mint += _amt
                    elif p.get("op") in ("burn", "redeem"):
                        _burn += _amt
                try:
                    if int(_pub_ins.get("auth_mint_total", -1)) != _mint \
                            or int(_pub_ins.get("auth_burn_total", -1)) != _burn:
                        self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: mint/burn total mismatch")
                        return False
                except (TypeError, ValueError):
                    self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: invalid auth total")
                    return False
            else:
                if slot_hex(_pub_ins.get("auth_acc") or "0") != 0:
                    self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: "
                             f"no authorization but auth_acc != 0")
                    return False
            if _pub_ins.get("auth_acc") is not None:
                _want_acc = fq_to_hex(zkp.auth_acc_of(_auths)).lower()
                if _want_acc != str(_pub_ins["auth_acc"]).lower():
                    self.log(f"[{self.chain_id}] h{blk.height} y light verification failed: "
                             f"auth_acc does not match this block's auths (witness/sidecar from different sources)")
                    return False
            return True
        except Exception as _e:
            self.log(f"[{self.chain_id}] h{blk.height} y light verification error: {_e}")
            return False

    def retry_pending_y(self):
        pend = self.pending_y_heights()
        if not pend:
            return 0, 0
        try:
            st = self._y_query("/state", {})
        except Exception as e:
            self.log(f"[{self.chain_id}] failed to query y inclusion progress: {e}")
            return 0, len(pend)
        y_h = int(((st or {}).get("chains") or {}).get(self.chain_id, {}).get("last_height", -1))
        done = sum(1 for h in pend if h <= y_h)
        return done, len(pend) - done

    def _tee_only(self) -> bool:
        import config as _C
        return _C.proof_mode(self.cfg) == "tee"

    def _y_payload(self, blk) -> dict:
        body = {"header": {"chain_id": self.chain_id, "height": blk.height,
                           "prev": blk.prev_hex, "txroot": blk.txroot,
                           "ts": int(blk.ts),
                           "mark": getattr(blk, "mark", None)},
                "chain_url": self.self_url}
        if not self._tee_only():
            body["proof"] = blk.proof
        if getattr(blk, "tee", None):
            body["tee"] = blk.tee
        if getattr(blk, "auths", None):
            body["auths"] = blk.auths
        return body

    def submit_payload_to_y(self, body: dict):
        return http_post(self.y_url.rstrip("/") + "/submit_block", body)

    def submit_to_y(self, blk):
        try:
            import os as _os4
            if _os4.environ.get("POC_TEE_DEBUG_SUBMIT"):
                print(f"[submit_to_y] h{blk.height} registered={self.registered} "
                      f"proof={blk.proof is not None} "
                      f"tee={getattr(blk, 'tee', None) is not None} "
                      f"mark={getattr(blk, 'mark', None)}")
            if not self.registered:
                _reg = self.register()
                self.log(f"[{self.chain_id}] auto-registering with y before submit: {str(_reg)[:80]}")
                if not _reg.get("ok"):
                    self._last_submit_net = True
                    return False
            body = {"header": {"chain_id": self.chain_id, "height": blk.height,
                               "prev": blk.prev_hex, "txroot": blk.txroot,
                               "ts": int(blk.ts),
                               "mark": getattr(blk, "mark", None)},
                    "chain_url": self.self_url}
            if not self._tee_only():
                body["proof"] = blk.proof
            if getattr(blk, "tee", None):
                body["tee"] = blk.tee
            if getattr(blk, "auths", None):
                body["auths"] = blk.auths
            if _os4.environ.get("POC_TEE_DEBUG_SUBMIT"):
                print(f"[submit_to_y] sending to y: keys={sorted(body)}")
            res = self.submit_payload_to_y(body)
            self.log(f"[{self.chain_id}] h{blk.height} -> y: {res}")
            if self._y_accepted(res, blk):
                self._last_submit_net = False
                return True
            if res is not None:
                self._last_submit_net = False
                self.log(f"[{self.chain_id}] h{blk.height} not included by y, left for backfill")
                return False
            self._last_submit_net = True
            return False
        except Exception as e:
            self._last_submit_net = (getattr(e, "http_status", 0) >= 500
                                     or isinstance(e, (OSError, TimeoutError)))
            self.log(f"[{self.chain_id}] submit to y failed: {e} (registered; the background will backfill)")
            return False

    def confirm_onchain(self, blk):
        try:
            resp = self._y_query("/spv_by_hash", {"hash": blk.hash.hex()})
        except Exception as e:
            self.log(f"[{self.chain_id}] failed to query y inclusion status: {e}")
            return False, None
        return bool(resp and resp.get("exists") and resp.get("on_chained")), resp

    def purge_local_proof(self, blk):
        blk.proof = None
        blk.tee = None
        blk.auths = []

    def register(self):
        try:
            _st = http_get(self.y_url.rstrip("/") + "/state", timeout=3)
        except Exception:
            _st = None
        _prev = (((_st or {}).get("chains") or {}).get(self.chain_id) or {})
        _purl, _ph = _prev.get("url"), _prev.get("last_height")
        try:
            _ph = int(-1 if _ph is None else _ph)
        except (TypeError, ValueError):
            _ph = -1
        if (_purl and _purl != self.self_url and _ph >= 0
                and not os.environ.get("DEMO_X_FORCE_REGISTER")):
            self.reg_blocked = True
            return {"ok": False, "code": "CHAIN_URL_CONFLICT",
                    "error": (f"y already registered {self.chain_id} as {_purl} ({_ph + 1} blocks in place), "
                              f"while this instance is {self.self_url} => refusing to overwrite. To take over this chain deliberately: "
                              "bash run.sh reset, or restart this node with DEMO_X_FORCE_REGISTER=1.")}
        try:
            _body = {"chain_id": self.chain_id, "url": self.self_url}
            if os.environ.get("DEMO_X_FORCE_REGISTER"):
                _body["force"] = True
            r = http_post(self.y_url.rstrip("/") + "/register", _body)
            if r.get("ok"):
                self.registered = True
            return r
        except Exception as e:
            if getattr(e, "code", None) == "CHAIN_URL_CONFLICT":
                self.reg_blocked = True
                return {"ok": False, "code": "CHAIN_URL_CONFLICT",
                        "error": str(e)}
            return {"error": str(e)}

    def _accept_src_header(self, h: dict, y_url: str) -> str:
        chain_id, height = h["chain_id"], h["height"]
        try:
            core = {k: h[k] for k in ("chain_id", "height", "prev", "txroot", "ts")}
        except KeyError as e:
            return f"block header is missing field {e}"
        xhh = block_header_hash_hex(core)
        if h.get("hash") and h["hash"] != xhh:
            return "block header hash is not self-consistent"

        old = self.src_headers.get((chain_id, height))
        if old and old["hash"] != xhh:
            return "same-height header differs from the recorded one (fork)"

        if height == 0:
            if h["prev"] != ZERO_HEX:
                return "invalid genesis prev"
        else:
            prev = self.src_headers.get((chain_id, height - 1))
            if prev is None:
                r = http_get(y_url.rstrip("/") + "/header_by_hash",
                             {"hash": h["prev"]})
                if not r.get("exists"):
                    return f"prev {h['prev'][:12]}... does not exist on y, cannot link"
                if r.get("chain_id") != chain_id or int(r.get("height", -1)) != height - 1:
                    return (f"prev resolved to the wrong place: y says {r.get('chain_id')}"
                           f" h{r.get('height')}, expected {chain_id} h{height - 1}")
                self.src_headers[(chain_id, height - 1)] = {
                    "hash": h["prev"], "prev": r.get("prev"),
                    "chain_id": chain_id, "height": height - 1}
                prev = self.src_headers[(chain_id, height - 1)]
            if prev["hash"] != h["prev"]:
                return "prev does not link to a locally verified header"
        self.src_headers[(chain_id, height)] = {"hash": xhh, "prev": h["prev"],
                                             "chain_id": chain_id, "height": height,
                                             "txroot": h.get("txroot"),
                                             "mark": h.get("mark")}
        return ""

    def y_mark_height(self):
        try:
            st = http_get(self.y_url.rstrip("/") + "/state")
            return len(st.get("y_blocks", [])) - 1
        except Exception:
            return -1

    def retry_crosschain_sync(self) -> bool:
        if self._sync_ok and not self._ledger_incomplete:
            return True
        with self._lock:
            if self._ledger_incomplete:
                try:
                    ok = self._rebuild_ledger()
                except Exception as _e:
                    self.log(f"[{self.chain_id}] ledger rebuild failed ({_e}), retry next round")
                    return False
                if not ok:
                    self.log(f"[{self.chain_id}] after the rebuild {self._missing_cci} cross-chain inputs are still missing"
                             f" => block production stays paused")
                    return False
                self._sync_ok = True
                self._ledger_incomplete = False
                self._ledger_warned = False
                self.log(f"[{self.chain_id}] ✓ cross-chain imports filled in, ledger rebuilt"
                         f" ({len(self.blocks)} blocks / balance={self.balance}) => resuming block production")
                return True
            try:
                rep = self.sync_from_y() or {}
            except Exception as _e:
                self.log(f"[{self.chain_id}] background resync failed ({_e})")
                return False
            if rep.get("error"):
                self.log(f"[{self.chain_id}] background resync failed ({rep['error']})")
                return False
            self._sync_ok = True
            self.log(f"[{self.chain_id}] background resync done: imported {len(self.imported)} cross-chain UTXOs / "
                     f"{len(self.src_headers)} source headers")
            return True

    def _rebuild_ledger(self) -> bool:
        self.utxos.clear()
        self.utxo_slots.clear()
        self.spent.clear()
        self.imported.clear()
        self.xout_seen.clear()
        self.xin_seen.clear()
        self.blocks.clear()
        self.txid_index.clear()
        self._gen_witness.clear()
        self.balance = 0
        self.total_supply = 0
        self.next_idx = 0
        self._missing_cci = 0
        self.acct_hist.clear()
        self._consolidate_at = -1
        self._claim_sweep_ms = 0
        self.synced.clear()
        self.src_headers.clear()
        rep = self.sync_from_y() or {}
        if rep.get("error"):
            raise RuntimeError(rep["error"])
        self._load_from_disk(state_height=-1,
                             wit_from=self.submitted_height + 1)
        self._load_proofs()
        return self._missing_cci == 0


    def _read_ref_pair(self, h: int, j: int, want=None):
        try:
            r = self.store.load_ref(f"r{h}_{j}.json")
            s = self.store.load_ref(f"s{h}_{j}.json")
        except Exception as e:
            self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] read failed: {e}")
            return None
        if not r or not s:
            if r or s:
                self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] has only one file"
                         f" (r={bool(r)} s={bool(s)}) => treated as missing")
            return None
        try:
            src = str(r["src"])
            txid = str(r["txid"]).lower()
            idx = int(r["index"])
            src_h = int(r["src_height"])
            src_hash = str(r["src_hash"]).lower()
            hdr = dict(r.get("src_header") or {})
            src_tx_j = dict(r.get("src_tx") or {})
            spv = dict(s.get("x_tx_spv") or {})
        except Exception as e:
            self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] has incomplete fields: {e}")
            return None
        try:
            _same = (str(s.get("src")) == src
                     and str(s.get("txid")).lower() == txid
                     and int(s.get("index", -1)) == idx
                     and int(s.get("src_height", -1)) == src_h
                     and str(s.get("src_hash")).lower() == src_hash)
        except Exception:
            _same = False
        if not _same:
            self.log(f"[{self.chain_id}] h{h} ref/r and ref/s[{j}] point to different imports"
                     f" (files replaced or mixed up) => rejected")
            return None
        if want is not None and (src, txid, idx) != (str(want[0]),
                                                     str(want[1]).lower(),
                                                     int(want[2])):
            self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] points to "
                     f"{src}/{txid[:12]}:{idx}, which does not match the in-block input "
                     f"{want[0]}/{str(want[1])[:12]}:{want[2]} => rejected")
            return None

        def _integ(obj):
            _dg, _bd = obj.get("state_digest"), obj.get("state_binding")
            if not (_dg and _bd):
                return None
            if str(obj.get("state_header_hash") or "").lower() != src_hash:
                return False
            return imp_digest(obj) == _dg and imp_binding(obj, src_hash) == _bd

        _ir, _is = _integ(r), _integ(s)
        if _ir is False or _is is False:
            self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] digest/binding mismatch"
                     f" (r={_ir} s={_is}) => refusing to load (no silent ledger fabrication)")
            return None

        try:
            core = {k: hdr.get(k) for k in
                    ("chain_id", "height", "prev", "txroot", "ts")}
            _bad = None
            if core["chain_id"] != src:
                _bad = f"src_header.chain_id={core['chain_id']!r} != {src!r}"
            elif int(core["height"]) != src_h:
                _bad = f"src_header.height={core['height']} != src_height={src_h}"
            elif str(hdr.get("hash") or "").lower() != src_hash:
                _bad = "src_header.hash does not match src_hash"
            elif core["ts"] is None:
                if not getattr(self, "_ref_ts_warned", False):
                    self._ref_ts_warned = True
                    self.log(f"[{self.chain_id}] the source header in ref has no ts (old data) => "
                             f"skipping the header hash recompute; re-prove to generate a complete ref")
            elif block_header_hash_hex(core) != src_hash:
                _bad = "src_header recomputed hash does not match src_hash"
            if _bad:
                self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] source header untrusted: {_bad}")
                return None
            if s.get("y_header") is None:
                if not getattr(self, "_ref_yhdr_warned", False):
                    self._ref_yhdr_warned = True
                    self.log(f"[{self.chain_id}] ref/s has no y header (old data) => "
                             f"skipping the y header recompute; re-prove to generate a complete SPV bundle")
            else:
                try:
                    _y_header_verified(s["y_header"])
                except ChainError as e:
                    self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] y header untrusted: {e}")
                    return None
            _stx = Transaction.from_json(src_tx_j)
            if _stx.chain_id != src:
                self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] src_tx.chain_id="
                         f"{_stx.chain_id!r} != {src!r}")
                return None
            if _stx.txid.hex() != txid:
                self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] src_tx recomputed txid "
                         f"{_stx.txid.hex()[:12]}... != {txid[:12]}…")
                return None
            if not 0 <= idx < len(_stx.outputs):
                self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] index={idx} out of range")
                return None
            o = _stx.outputs[idx]
            if o.dst != self.chain_id:
                self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] output dst={o.dst!r} "
                         f"is not this chain {self.chain_id!r} (a local output cannot be a cross-chain output)")
                return None
            amt = int(o.amount)
            if not 0 < amt < _AMT_MAX:
                self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] amount out of range: {amt}")
                return None
            tx_i = int(spv.get("tx_index", -1))
            if tx_i < 0 or len(spv.get("siblings") or []) != SXA.TXDEPTH:
                self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] level-2 SPV path is incomplete")
                return None
            if not verify_merkle_path(txid, spv["siblings"],
                                      idx_bits(tx_i, SXA.TXDEPTH),
                                      core["txroot"]):
                self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] level-2 SPV fails"
                         f" (the source tx is not in the source block txroot)")
                return None
        except Exception as e:
            self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] recompute failed: {e}")
            return None

        rec = {"chain_id": self.chain_id, "txid": txid, "index": idx,
               "amount": amt, "addr": recipient_to_json(o.addr),
               "dst": self.chain_id, "ref": txid, "src": src,
               "spv_height": src_h,
               "tx_sib": list(spv["siblings"]), "tx_index": tx_i,
               "src_tx": src_tx_j,
               "x_header": {"chain_id": src, "height": src_h,
                            "prev": core["prev"], "txroot": core["txroot"],
                            "ts": core["ts"], "hash": src_hash,
                            "mark": hdr.get("mark")},
               "y_header": s.get("y_header"),
               "y_inclusion": s.get("y_inclusion")}
        if _ir is None or _is is None:
            self.log(f"[{self.chain_id}] h{h} ref/r,s[{j}] old format (no digest) "
                     f"passed the content check => upgraded to the digest format")
            for _nm, _obj in ((f"r{h}_{j}.json", r), (f"s{h}_{j}.json", s)):
                try:
                    self.store.save_ref(_nm, self._seal_ref(_obj, src_hash))
                except Exception as e:
                    self.log(f"[{self.chain_id}] h{h} {_nm} upgrade write-back failed: {e}")
        return rec

    def _load_block_imports(self, h: int, txs: list) -> int:
        n = 0
        for j in range(len(txs)):
            rec = self._read_ref_pair(h, j)
            if not rec:
                continue
            src = str(rec["src"])
            ref = bytes.fromhex(str(rec["txid"]))
            idx = int(rec["index"])
            if (src, ref, idx) in self.utxos or (src, ref, idx) in self.spent:
                continue
            u = UTXO(src, ref, idx, int(rec["amount"]),
                     recipient_from_json(rec["addr"]), self.chain_id)
            self.utxos[u.key()] = u
            n += 1
        if n:
            self.log(f"[{self.chain_id}] h{h} restored {n} already-imported cross-chain UTXOs from ref/r,s")
        return n

    def _load_imports(self):
        try:
            names = [f for f in self.store.list_ref() if f.startswith("imp_")]
        except Exception:
            names = []
        n = 0
        for name in names:
            try:
                d = self.store.load_ref(name) or {}
                _xh = str((d.get("x_header") or {}).get("hash") or "").lower()
                _dg, _bd = d.get("state_digest"), d.get("state_binding")
                if not (_xh and _dg and _bd):
                    self.log(f"[{self.chain_id}] {name} has no digest/binding, refusing to load"
                             f" (waiting for the sender to push again)")
                    continue
                if d.get("state_header_hash") != _xh or imp_digest(d) != _dg \
                        or imp_binding(d, _xh) != _bd:
                    self.log(f"[{self.chain_id}] {name} digest/binding mismatch, refusing to load"
                             f" (waiting for the sender to push again)")
                    continue
                _ik = (str(d["src"]), str(d["txid"]).lower(), int(d["index"]))
                if _ik in {(str(e.get("src")), str(e.get("ref")), int(e.get("index", -1)))
                           for e in self.imported if "ref" in e}:
                    continue
                key = (str(d["src"]), str(d["txid"]).lower(), int(d["index"]))
                u = UTXO(key[0], bytes.fromhex(key[1]), key[2], int(d["amount"]),
                         recipient_from_json(d.get("addr", d.get("pubkey"))), str(d["dst"]))
                self.utxos[u.key()] = u
                self.imported.append(d)
                n += 1
            except Exception as e:
                self.log(f"[{self.chain_id}] failed to load {name} (skipped): {e}")
        if n:
            self.log(f"[{self.chain_id}] offline-restored {n} cross-chain imports from ref/"
                     f" (independent of y / the source chain)")

    def import_cco(self, p: dict) -> dict:
        with self._lock:
            return self._import_cco_locked(p)

    def _auto_claim_cci(self, u) -> dict:
        if u.key() not in self.utxos:
            return {"ok": True, "already": True}
        if any(i.key == u.key() for _t in self.mempool for i in _t.inputs):
            return {"ok": True, "pending": True}
        _tx = Transaction(
            [TxIn(u.txid, u.index, u.chain_id, u.addr)],
            [TxOut(int(u.amount), u.addr, self.chain_id)],
            f"cci-claim:{u.txid.hex()[:16]}:{u.index}", None,
            chain_id=self.chain_id, ts=int(self.now_ms()))
        try:
            _res = self._submit(_tx)
            _out = {"ok": True, "txid": _tx.txid.hex()}
            if _res.get("paired_consolidate"):
                _out["paired_consolidate"] = _res["paired_consolidate"]
            self.log(f"[{self.chain_id}] ✓ CCI auto-landed "
                     f"{u.txid.hex()[:12]}:{u.index} -> "
                     f"{recipient_to_json(u.addr)!r}({u.amount})")
            return _out
        except Exception as e:
            self.log(f"[{self.chain_id}] ✗ CCI auto-landing failed ({e}); "
                     f"the chain's self-heal thread retries later (sweep_pending_claims)")
            return {"ok": False, "error": str(e)}

    def sweep_pending_claims(self, throttle_s: float = 0.0) -> dict:
        with self._lock:
            if getattr(self, "_ledger_incomplete", False):
                return {"ok": True, "checked": 0, "claimed": 0, "pending": 0,
                        "failed": 0, "skipped": "ledger_incomplete"}
            _now = int(self.now_ms())
            if (throttle_s > 0
                    and _now - int(getattr(self, "_claim_sweep_ms", 0))
                    < int(throttle_s * 1000)):
                return {"ok": True, "checked": 0, "claimed": 0, "pending": 0,
                        "failed": 0, "skipped": "throttled"}
            self._claim_sweep_ms = _now
            cands = [u for u in list(self.utxos.values()) if not self._is_local(u)]
            claimed = pending = failed = 0
            errors = []
            for u in cands:
                r = self._auto_claim_cci(u)
                if r.get("already"):
                    continue
                if r.get("pending"):
                    pending += 1
                elif r.get("ok"):
                    claimed += 1
                else:
                    failed += 1
                    errors.append({"utxo": f"{u.txid.hex()[:12]}:{u.index}",
                                   "error": str(r.get("error"))[:160]})
            return {"ok": True, "checked": len(cands), "claimed": claimed,
                    "pending": pending, "failed": failed, "errors": errors}

    def _y_tree_y_by_hash(self, hh: str, timeout: float = 3.0):
        try:
            r = self._y_query_fast("/tree_y", {"hash": str(hh)}, timeout=timeout)
        except Exception:
            return None
        return r if isinstance(r, dict) else None

    def _import_cco_locked(self, p: dict) -> dict:
        try:
            src, dst = str(p["src"]), str(p["dst"])
            txid = str(p["txid"]).lower()
            index = int(p["index"])
            xh = dict(p["x_header"]); spv = dict(p["tx_spv"])
            yh = _y_header_verified(p["y_header"])
            yi = dict(p["y_inclusion"])
            src_tx = dict(p["src_tx"])
        except Exception as e:
            return {"ok": False, "error": f"payload is missing fields or has wrong types: {e}"}

        if dst != self.chain_id:
            return {"ok": False, "error": f"dst={dst} is not this chain ({self.chain_id})"}
        if src == self.chain_id:
            return {"ok": False, "error": "src cannot be this chain itself"}
        if not txid or len(txid) != HASH_HEX_LEN:
            return {"ok": False, "error": f"txid is not {HASH_BYTES}-byte hex"}

        _ty = self._y_tree_y_by_hash(yh["hash"])
        if _ty is not None:
            if not _ty.get("exists"):
                return {"ok": False,
                        "error": (f"y has no such y header ({str(yh['hash'])[:12]}...)"
                                  "=> the y header in the SPV was never produced by y (possibly forged)")}
            if int(_ty.get("y_height", -1)) != int(yh["height"]):
                return {"ok": False,
                        "error": (f"the y height of that header is {_ty.get('y_height')}, which does not match the payload's "
                                  f"{yh['height']}")}

        key = (src, bytes.fromhex(txid), index)

        try:
            tx = Transaction.from_json(src_tx)
        except Exception as e:
            return {"ok": False, "error": f"failed to parse src_tx: {e}"}
        if tx.chain_id != src:
            return {"ok": False, "error": f"src_tx.chain_id={tx.chain_id} does not match src={src}"}
        if tx.txid.hex() != txid:
            return {"ok": False, "error": f"recomputed txid mismatch: {tx.txid.hex()[:16]}... != {txid[:16]}..."}
        if not 0 <= index < len(tx.outputs):
            return {"ok": False, "error": f"index={index} out of range (the tx has {len(tx.outputs)} outputs)"}
        if index != len(tx.outputs) - 1:
            return {"ok": False,
                    "error": (f"a cross-chain output must be the last output of the source tx: "
                              f"index={index}, the tx has {len(tx.outputs)} outputs"
                              f" (circuit constraint xin_idx_0 == n_out-1, otherwise the CCI step is unprovable)")}
        out = tx.outputs[index]
        if out.dst != self.chain_id:
            return {"ok": False, "error": f"output dst={out.dst} is not this chain"}
        try:
            _amt_in = int(out.amount)
        except (TypeError, ValueError):
            return {"ok": False, "error": f"invalid import amount: {out.amount!r}"}
        if not (0 < _amt_in < _AMT_MAX):
            return {"ok": False,
                    "error": f"import amount out of range: {_amt_in} (requires 0 < x < 2^64)"}
        if int(p.get("amount", out.amount)) != int(out.amount) or \
                recipient_from_json(p.get("addr", p.get("pubkey", ""))) != out.addr:
            return {"ok": False, "error": "payload amount/addr does not match the transaction body"}
        tx_idx = int(spv.get("tx_index", -1))
        if tx_idx < 0:
            return {"ok": False, "error": "tx_spv is missing tx_index (index of the source tx inside the block)"}
        if len(spv.get("siblings") or []) != SXA.TXDEPTH:
            return {"ok": False, "error": f"level-2 SPV path length must be {SXA.TXDEPTH}"}
        if spv.get("txroot") and str(spv["txroot"]).lower() != str(xh.get("txroot", "")).lower():
            return {"ok": False, "error": "tx_spv.txroot does not match x_header.txroot"}
        if not verify_merkle_path(txid, spv["siblings"],
                                  idx_bits(tx_idx, SXA.TXDEPTH), xh.get("txroot", "")):
            return {"ok": False, "error": "level-2 SPV fails: the source tx is not in that block's txroot"}

        core = {k: xh.get(k) for k in ("chain_id", "height", "prev", "txroot", "ts")}
        if core["chain_id"] != src:
            return {"ok": False, "error": "x_header.chain_id does not match src"}
        try:
            calc_x = block_header_hash_hex({k: core[k] for k in
                                            ("chain_id", "height", "prev", "txroot", "ts")})
        except Exception as e:
            return {"ok": False, "error": f"invalid x header field: {e}"}
        if calc_x != str(xh.get("hash", "")).lower():
            return {"ok": False, "error": f"x header hash mismatch: {calc_x[:16]}..."}
        if not self.y_pubkey:
            return {"ok": False, "error": "this node has no y.addr, cannot verify the y header signature"}

        try:
            ycore = {k: yh.get(k) for k in ("chain_id", "height", "prev",
                                            "root_y", "ts")}
        except Exception:
            return {"ok": False, "error": "y_header is missing fields"}
        if not ycore.get("root_y") or not ycore.get("chain_id"):
            return {"ok": False, "error": "y_header is missing root_y/chain_id"}
        try:
            calc_y = y_block_header_hash_hex(ycore)
        except Exception as e:
            return {"ok": False, "error": f"invalid y header field: {e}"}
        if calc_y != str(yh.get("hash", "")).lower():
            return {"ok": False, "error": f"y header hash mismatch: {calc_y[:16]}..."}
        ytee = dict(p.get("y_tee") or {})
        _ysig = str(ytee.get("sig") or "")
        if not _ysig:
            return {"ok": False, "error": "missing y header signature (did y not generate y_tee.sig?)"}
        try:
            from secp256k1 import verify as _secp_verify
            from model import y_block_digest
            if not _secp_verify(self.y_pubkey, y_block_digest(ycore),
                                bytes.fromhex(_ysig)):
                return {"ok": False, "error": "y header signature does not verify (not signed by the current y)"}
        except Exception as e:
            return {"ok": False, "error": f"y block signature verification error: {e}"}
        leaf = y_included_leaf({**core, "mark": xh.get("mark")}).hex()
        y_idx = int(yi.get("index", -1))
        if y_idx < 0:
            return {"ok": False, "error": "y_inclusion is missing index (index of the source block inside the y block)"}
        if len(yi.get("siblings") or []) != SXA.YDEPTH:
            return {"ok": False, "error": f"level-1 SPV path length must be {SXA.YDEPTH}"}
        if not verify_merkle_path(leaf, yi["siblings"],
                                  idx_bits(y_idx, SXA.YDEPTH), ycore["root_y"]):
            return {"ok": False, "error": "level-1 SPV fails: the source block header is not in that y block's inclusion root"}

        srcs = {i.src_chain for i in tx.inputs}
        if srcs - {src}:
            return {"ok": False, "error": f"the source tx references inputs from other chains {sorted(srcs - {src})}"}

        if key in self.utxos or any(
                str(e.get("src")) == src and str(e.get("ref")) == txid
                and int(e.get("index", -1)) == index
                for e in self.imported if "ref" in e):
            return {"ok": True, "duplicate": True, "src": src,
                    "txid": txid, "index": index}
        _xk = xin_key(bytes.fromhex(txid), self.chain_id)
        if _xk in self.xin_seen or _xk in self.xin_pending:
            return {"ok": True, "duplicate": True, "spent": True, "src": src,
                    "txid": txid, "index": index}

        rec = {"chain_id": dst, "txid": txid, "index": index,
               "amount": int(out.amount), "addr": recipient_to_json(out.addr), "dst": dst,
               "ref": txid, "src": src, "spv_height": int(core["height"]),
               "tx_sib": spv["siblings"], "tx_index": tx_idx, "src_tx": src_tx,
               "x_header": {"chain_id": src, "height": int(core["height"]),
                            "prev": core["prev"], "txroot": core["txroot"],
                            "ts": core["ts"],
                            "hash": calc_x, "mark": xh.get("mark")},
               "y_header": yh, "y_tee": ytee,
               "y_inclusion": {"y_height": int(yi["y_height"]), "index": y_idx,
                               "included_root": yi["included_root"],
                               "siblings": yi["siblings"]},
               "imported_at": time.time()}
        rec["state_header_hash"] = calc_x
        rec["state_digest"] = imp_digest(rec)
        rec["state_binding"] = imp_binding(rec, calc_x)
        name = f"imp_{src}_{txid[:16]}_{index}.json"
        self.store.save_ref(name, rec)
        u = UTXO(src, bytes.fromhex(txid), index, int(out.amount),
                 out.addr, dst)
        self.utxos[u.key()] = u
        self.imported.append(rec)
        self.log(f"[{self.chain_id}] ✓ received a cross-chain output from {src}: {txid[:12]}:{index}"
                 f" ({out.amount}) => ref/{name}, spendable immediately")
        if self._ledger_incomplete:
            self._sync_ok = False
        return {"ok": True, "src": src, "txid": txid, "index": index,
                "amount": int(out.amount),
                "cci_claim": self._auto_claim_cci(u)}

    def _pushed_path(self) -> str:
        return os.path.join(self.store.root, "pushed.idx")

    def _load_pushed(self):
        path = self._pushed_path()
        legacy = os.path.join(self.store.root, "pushed.log")
        if not os.path.exists(path) and os.path.exists(legacy):
            try:
                os.replace(legacy, path)
            except OSError:
                path = legacy
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    a = line.strip().split("|")
                    if len(a) == 3:
                        try:
                            self._pushed.add((a[0], a[1], int(a[2])))
                        except ValueError:
                            pass
        except FileNotFoundError:
            return
        except OSError as e:
            self.log(f"[{self.chain_id}] failed to read {os.path.basename(path)} (ignored): {e}")

    def _mark_pushed(self, key):
        self._pushed.add(key)
        try:
            with open(self._pushed_path(), "a", encoding="utf-8") as f:
                f.write("%s|%s|%d\n" % key)
                f.flush()
                os.fsync(f.fileno())
        except OSError as e:
            self.log(f"[{self.chain_id}] failed to write pushed.idx (will re-push next round): {e}")

    def health(self) -> dict:
        with self._lock:
            tip = len(self.blocks) - 1
            sh = int(self.submitted_height)
            pend = list(range(sh + 1, tip + 1)) if tip >= sh else []
            return {"chain_id": self.chain_id, "height": len(self.blocks),
                    "tip_height": tip, "submitted_height": sh, "pending": pend,
                    "mempool": len(self.mempool), "utxos": len(self.utxos),
                    "registered": bool(self.registered),
                    "ledger_incomplete": bool(getattr(self, "_ledger_incomplete", False)),
                    "cci_pending": sum(1 for t in self.mempool
                                       if any(self._xin_src(i) for i in t.inputs)),
                    "cci_unclaimed": sum(1 for u in self.utxos.values()
                                         if not self._is_local(u)),
                    "stuck": dict(self._stuck) if self._stuck else None,
                    "tee_lag": dict(self._tee_lag) if self._tee_lag else None}

    def _peer_url(self, dst: str):
        u = (self.peer_urls or {}).get(dst)
        if u:
            return u
        try:
            for h in http_get(self.y_url.rstrip("/") + "/headers"):
                if h.get("chain_id") == dst and h.get("chain_url"):
                    self.peer_urls[dst] = h["chain_url"]
                    return h["chain_url"]
        except Exception:
            pass
        return None

    def _push_payload(self, blk, ti, tx, oi, out, q):
        txids = [t.txid.hex() for t in blk.txs]
        sibs, bits = tx_path_sparse(txids, ti)
        _mark = q.get("mark")
        if _mark is None:
            _mark = getattr(blk, "mark", None)
        core = blk.core()
        return {"src": self.chain_id, "txid": tx.txid.hex(), "index": oi,
                "amount": int(out.amount), "addr": recipient_to_json(out.addr),
                "dst": out.dst, "src_tx": tx.to_json(),
                "x_header": {"chain_id": core["chain_id"], "height": core["height"],
                             "prev": core["prev"], "txroot": core["txroot"],
                             "ts": core["ts"],
                             "hash": blk.hash.hex(),
                             "mark": _mark},
                "tx_spv": {"out_index": oi, "tx_index": ti, "siblings": sibs,
                           "txroot": core["txroot"], "leaf": tx.txid.hex()},
                "y_header": _y_header_verified(q.get("y_header")),
                "y_tee": q.get("y_tee"),
                "y_inclusion": {"y_height": q["y_height"], "index": q["index"],
                                "included_root": q["included_root"],
                                "siblings": q.get("siblings")}}

    def _register_cco(self, blk):
        for ti, tx in enumerate(blk.txs):
            for oi, o in enumerate(tx.outputs):
                if o.dst and o.dst != self.chain_id:
                    key = (self.chain_id, tx.txid.hex(), oi)
                    if key not in self._pushed:
                        self._pending_cco.add((tx.txid.hex(), blk, ti, oi))

    def _build_pending(self):
        for b in self.blocks:
            self._register_cco(b)

    def push_ccos(self) -> dict:
        sent = tried = 0
        q_cache = {}
        for entry in list(self._pending_cco):
            txid_hex, b, ti, oi = entry
            key = (self.chain_id, txid_hex, oi)
            if key in self._pushed:
                self._pending_cco.discard(entry)
                continue
            h = b.height
            q = q_cache.get(h)
            if q is None:
                try:
                    q = self._y_query("/inclusion",
                                      {"chain_id": self.chain_id, "height": h})
                except Exception:
                    q = None
                q_cache[h] = q
            if not q or not q.get("exists"):
                continue
            tx = b.txs[ti]
            o = tx.outputs[oi]
            url = self._peer_url(o.dst)
            if not url:
                self.log(f"[{self.chain_id}] push skipped: no address for destination chain {o.dst}"
                         f" (configure peer_urls or have y register chain_url)")
                continue
            tried += 1
            try:
                _payload = self._push_payload(b, ti, tx, oi, o, q)
            except ChainError as e:
                self.log(f"[{self.chain_id}] push {tx.txid.hex()[:12]}:{oi} skipped: {e}")
                continue
            try:
                r = http_post(url.rstrip("/") + "/import", _payload)
            except Exception as e:
                _detail = ""
                try:
                    _rd = getattr(e, "read", None)
                    if _rd:
                        _detail = "; response: " + _rd().decode("utf-8", "replace")[:240]
                except Exception:
                    pass
                self.log(f"[{self.chain_id}] push {tx.txid.hex()[:12]}:{oi} -> {o.dst}"
                         f" failed (retry next round): {e}{_detail}")
                continue
            if r.get("ok"):
                self._mark_pushed(key)
                self._pending_cco.discard(entry)
                sent += 1
                _cc = r.get("cci_claim") or {}
                if isinstance(_cc, dict) and _cc.get("ok") is False:
                    self.log(f"[{self.chain_id}] ⚠ {o.dst} received the cross-chain output "
                             f"{tx.txid.hex()[:12]}:{oi}, but its claim failed"
                             f" ({_cc.get('error')}); the peer self-heals, so no re-push")
                elif not r.get("duplicate"):
                    self.log(f"[{self.chain_id}] ✓ pushed cross-chain output "
                             f"{tx.txid.hex()[:12]}:{oi}({o.amount} -> {o.dst})")
            else:
                self.log(f"[{self.chain_id}] push rejected by {o.dst}: {r.get('error')}")
        return {"sent": sent, "tried": tried}

    def sync_from_y(self, y_url=None):
        y_url = y_url or self.y_url
        report = {"imported": [], "skipped": [], "proof_ok": 0, "proof_fail": 0}
        try:
            heads = http_get(y_url.rstrip("/") + "/headers")
        except Exception as e:
            return {"error": f"failed to reach y: {e}"}

        for h in sorted(heads, key=lambda x: (x["chain_id"], x["height"])):
            if h["chain_id"] == self.chain_id:
                continue
            why = self._accept_src_header(h, y_url)
            if why:
                report["skipped"].append(f"{h['chain_id']} h{h['height']} header untrusted: {why}")
                continue
            if (h["chain_id"], h["height"]) in self.synced:
                continue
            self.synced.add((h["chain_id"], h["height"]))
            try:
                _xhh = block_header_hash_hex(
                    {k: h[k] for k in ("chain_id", "height", "prev", "txroot", "ts")})
                rec = http_get(y_url.rstrip("/") + "/proof_by_hash",
                               {"hash": _xhh})
                pr = rec.get("proof") if isinstance(rec, dict) and rec.get("proof") else None
            except Exception as e:
                report["skipped"].append(f"failed to fetch proof {h['chain_id']}: {e}")
                continue
            if pr is None:
                report["skipped"].append(
                    f"failed to fetch proof {h['chain_id']} h{h['height']} (external store has no such hash)")
                continue
            if not zkp.verify(pr, h):
                report["proof_fail"] += 1
                report["skipped"].append(f"{h['chain_id']} h{h['height']} invalid proof")
                continue
            report["proof_ok"] += 1

        return report


