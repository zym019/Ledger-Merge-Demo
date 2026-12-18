
import hashlib
import os
import sys
import threading
import time

import config as C
from zkcore.hashing import HASH_BYTES
HASH_HEX_LEN = HASH_BYTES * 2
from chain import (ChainError, PUBKEY_BYTES, USERID_MAX_BYTES, XChain,
                   derive_user_priv, derive_user_pub, http_get, http_post,
                   is_valid_pubkey)
from model import (OFFLINE_SEP, addr_is_pubkey_str, ticket_nonce,
                   ticket_nonce_parts, Transaction, TxIn, TxOut, asset,
                   quote_payload, serve, recipient_from_json, recipient_to_json)
ZERO_HEX = "00" * HASH_BYTES

def _emit(*args, **kwargs):
    _now = time.time()
    kwargs.setdefault("flush", True)
    print(f"[{time.strftime('%H:%M:%S', time.localtime(_now))}"
          f".{int((_now % 1) * 1000):03d}]", *args, **kwargs)


_cfg_path = os.environ.get("DEMO_CONFIG")
if not _cfg_path:
    raise SystemExit(
        "set DEMO_CONFIG to point at this node's config file (one each for x1/x2/x3/y, "
        "see config.<node>.json in the demo root; DEMO_PROFILE picks the mode)")
CFG = C.load(_cfg_path)
try:
    PATHS = C.check_paths(CFG)
except C.PathCheckError as _e:
    _emit(f"[{CFG['node']['id']}] {_e}", flush=True)
    raise SystemExit(2)

CHAIN_CFG = CFG["chain_cfg"]
CHAIN_ID = CHAIN_CFG["id"]
_arg = os.environ.get("DEMO_CHAIN") or (sys.argv[1] if len(sys.argv) > 1 else None)
if _arg and _arg != CHAIN_ID:
    raise SystemExit(
        f"command-line chain id {_arg} does not match config {CFG['_path']} (node {CHAIN_ID})")
PARAMS = CFG["params"]

_MODE = C.proof_mode(CFG)
if _MODE in ("tee", "both") and not CFG.get("tee"):
    _why = (
        "params.tee_enabled=false" if not PARAMS.get("tee_enabled")
        else "y.tee_bls_pubkeys is empty")
    raise SystemExit(
        f"[{CHAIN_ID}] refusing to start: proof_mode={_MODE} but no TEE multisig config ({_why}).\n"
        f"  the {_MODE} mode neither produces nor trusts ZK proofs, so the multisig is the only block endorsement;"
        f"without it you would produce blocks with zero endorsement.\n"
        f"  -> either add the TEE config (python3 tee/keygen.py + y.tee_bls_pubkeys),\n"
        f"  -> or switch explicitly to DEMO_PROOF_MODE=zk.")
if _MODE == "zk" and not CFG.get("tee"):
    _emit(f"[{CHAIN_ID}] mode=zk: TEE multisig disabled (this side needs no enclave)", flush=True)

_emit(f"===== started {time.strftime('%Y-%m-%d %H:%M:%S')} =====")
PORT = CHAIN_CFG["port"]
CHAIN = XChain(CFG, CHAIN_CFG, log=_emit)

ACCOUNTS = CFG["accounts"]


def _q(self):
    from urllib.parse import parse_qs, urlparse
    return {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}


def _int_q(q, name, default=None):
    v = q.get(name)
    if v is None or v == "":
        return default
    try:
        return int(v)
    except (TypeError, ValueError):
        raise ChainError(f"parameter {name} must be an integer: {v!r}", code="BAD_QUERY")


_IMPORTED_PUBLIC = ("src", "ref", "index", "amount", "dst", "addr", "pubkey",
                    "spv_height", "imported_at", "state_header_hash")


def api_state(self):
    q = _q(self)
    st = CHAIN.state(blocks_from=_int_q(q, "blocks_from"),
                     blocks_limit=_int_q(q, "blocks_limit", 200),
                     utxos_from=_int_q(q, "utxos_from"),
                     utxos_limit=_int_q(q, "utxos_limit", 1000))
    _bal = st.pop("account_balances", {})
    _acc = {name: {"pub": a["pub"], "amount": _bal.get(a["pub"], 0)}
            for name, a in ACCOUNTS.items()}
    st["imported"] = [{k: e.get(k) for k in _IMPORTED_PUBLIC if k in e}
                      for e in (st.get("imported") or [])]
    st["imported_count"] = len(st["imported"])
    return st | {"accounts": _acc, "y_url": CHAIN.y_url,
                 "y_pubkey": CHAIN.y_pubkey.hex()}


def api_utxos(self):
    q = _q(self)
    pk = q.get("addr", q.get("pubkey"))
    pkb = recipient_from_json(pk) if pk is not None else None
    with CHAIN._lock:
        us = [u for u in CHAIN.utxos.values() if pkb is None or u.addr == pkb]
    f, n = XChain._window(len(us), _int_q(q, "from"), _int_q(q, "limit", 0))
    return {"total": len(us), "from": f, "count": n,
            "utxos": [u.to_json() for u in us[f:f + n]]}


def api_blocks(self):
    q = _q(self)
    return CHAIN.block_summaries(_int_q(q, "from"), _int_q(q, "limit", 200))


def api_headers(self):
    q = _q(self)
    hh = CHAIN.get_header_chain(10 ** 9)
    f, n = XChain._window(len(hh), _int_q(q, "from"), _int_q(q, "limit", 0))
    return {"total": len(hh), "from": f, "count": n, "headers": hh[f:f + n]}


def api_identity(self):
    try:
        import identity_bls as _IB
        _backend, _sig_len, _pk_len = _IB.BACKEND, _IB.SIG_LEN, _IB.PK_LEN
    except Exception:
        _backend, _sig_len, _pk_len = "unavailable", 48, 96
    return {"chain_id": CHAIN_ID,
            "bls_pub": (CHAIN.bls_pub.hex() if CHAIN.bls_pub else None),
            "bls_backend": _backend,
            "trust_anchor": CHAIN.trust_anchor_status(),
            "sig_modes": {"online": {"alg": "secp256k1", "sig_len": 64},
                          "offline": {"alg": "bls12-381-ibe",
                                      "sig_len": _sig_len,
                                      "pk_len": _pk_len}},
            "offline_key_id": {
                "format": "the offline address itself: userId~YYYYMMDD~N (e.g. bob~20270204~90); "
                          "key_id = address-YYYYMMDD",
                "example": "bob~20270204~90",
                "days_ahead": CHAIN.offline_key_days,
                "fixed_expiry": CHAIN.offline_key_expiry or None,
                "revoked": [],
            },
            "offline_nonce": {
                "format": "bts(6B, milliseconds) || rand(10B, random)",
                "bytes": 16,
                "example": "0193a1b2c3d4a1b2c3d4e5f60718293a",
                "unique_by": "B guarantees it (no duplicate rand for the same payee in the same millisecond)",
                "chain_key": "(addr, nonce): a number is single-use per payee and isolated across payees",
            },
            "offline_policy": CHAIN.offline_policy(),
            "offline_accounts": CHAIN.offline_acct_status(),
            "offline_sign_flow": {
                "order": ["B issues the number: POST /quote -> {nonce,b_id,b_ts,b_sig}",
                          "A verifies B: POST /quote/verify (verify key = P_pub pinned locally on A; "
                          "without a pin it answers 409 and never accepts bls_pub from the request)",
                          "A signs the payment: σ_A = sign(d(a_id), chain||H(B_payload))",
                          "B/third party: POST /transfer {decls:[...]} (carrying both signatures)"],
                "b_payload": "chain‖addr‖amount‖expiry‖nonce‖bts‖H(remark)",
                "a_payload": "chain||H(b_payload) (A has no ts/remark of its own)",
                "decl_fields": ["nonce", "from_id", "b_id", "b_ts", "b_sig",
                                "signature"],
                "ref_optional": "ref is optional for offline tickets (bound to the payer account, not to a UTXO); "
                                "required for online (whole-tx signature)",
                "require_b_sig": CHAIN.offline_require_b_sig,
                "both_sigs_required": bool(CHAIN.offline_require_b_sig),
                "why": "σ_B pins addr/amount/expiry/nonce/bts => A cannot pick its own number, "
                       "cannot swap the payee to grab a number; the b_id subject must also equal addr (keys are issued per "
                       "subject, so B never gets an id with A's prefix)",
            },
            "accounts": "userId or a 65B pubkey (isomorphic; from_id = subject + -YYYYMMDD)"}


def api_healthz(self):
    import socket
    from urllib.parse import urlparse

    def _tcp_ok(url: str) -> bool:
        try:
            u = urlparse(url)
            with socket.create_connection((u.hostname, u.port or 80), timeout=2):
                return True
        except Exception:
            return False

    h = CHAIN.health()
    tee = CHAIN.tee or {}
    h.update({
        "y_url": CHAIN.y_url, "y_reachable": _tcp_ok(CHAIN.y_url),
        "tee": {"backend": tee.get("backend"), "t": tee.get("t"),
                "members": len(tee.get("members") or [])},
        "last_attest_error": getattr(CHAIN, "_last_attest_err", None),
    })
    _reasons = []
    if not h["y_reachable"]:
        _reasons.append("y is unreachable")
    if h["ledger_incomplete"]:
        _reasons.append("ledger incomplete (cross-chain imports missing)")
    if h.get("stuck"):
        _reasons.append(
            f"chain halted: proving h{(h.get('stuck') or {}).get('height')} failed permanently")
    try:
        _max_pend = int((CHAIN.params or {}).get("health_max_pending", 32) or 32)
    except (TypeError, ValueError):
        _max_pend = 32
    _np = len(h.get("pending") or [])
    if _np > _max_pend:
        _reasons.append(f"submission backlog {_np} blocks (> {_max_pend}): the submit thread cannot keep up with y")
    h["ok"] = not _reasons
    h["reasons"] = _reasons
    return h


def _req_txid(q: dict) -> str:
    h = str(q.get("txid") or "").strip().lower()
    if not h:
        raise ChainError(f"missing required parameter txid ({HASH_BYTES}-byte hex)", code="MISSING_TXID")
    if len(h) != HASH_HEX_LEN or any(c not in "0123456789abcdef" for c in h):
        raise ChainError(f"txid must be {HASH_HEX_LEN}-char hex: {h[:16]!r}...", code="BAD_TXID")
    return h


def api_tx(self):
    return CHAIN.get_tx_json(_req_txid(_q(self))) or {
        "ok": False, "error": "transaction not found", "code": "TX_NOT_FOUND"}


def api_txs(self):
    q = _q(self)
    account = q.get("account"); remark = q.get("remark")
    limit = _int_q(q, "limit", 50); from_ = _int_q(q, "from", 0)
    pub = None
    if account:
        pub = (ACCOUNTS.get(account) or {}).get("pub") or account
    rows = CHAIN.find_txs(pub=pub, remark=remark, limit=limit, from_=from_)
    return {"ok": True, "txs": rows,
            "page": {"from": from_, "limit": limit, "returned": len(rows)}}


def api_spv(self):
    r = CHAIN.get_tx_json(_req_txid(_q(self)))
    return r if r else {"ok": False, "error": "transaction not found", "code": "TX_NOT_FOUND"}


def api_ref(self):
    q = _q(self)
    name = q.get("name")
    if name:
        base = os.path.basename(name)
        if base != name or not base.endswith(".json") or not (
                base[:1] in ("r", "s") or base.startswith("imp_")):
            return {"error": "name only accepts r<height>_<index>.json / s<height>_<index>.json"}
        try:
            return CHAIN.store.load_ref(base) or {"error": "not found"}
        except ValueError as e:
            return {"error": str(e)}
    return {"ref": CHAIN.store.list_ref()}


def _recipient_bytes(s: str) -> bytes:
    try:
        return recipient_from_json(str(s))
    except ValueError as e:
        raise ChainError(f"invalid recipient: {e}")


def api_submit(body: dict):
    signer = body.get("signer")
    if signer in ACCOUNTS:
        priv, pub = ACCOUNTS[signer]["priv"], ACCOUNTS[signer]["pub"]
    elif CHAIN.user_master is not None:
        priv = derive_user_priv(CHAIN.user_master, signer)
        pub = derive_user_pub(CHAIN.user_master, signer).hex()
    else:
        raise ChainError(f"unknown signer: {signer}")

    ins = []
    for i in body.get("ins", []):
        ins.append(TxIn(bytes.fromhex(i["ref"]), i["index"],
                        i.get("src", CHAIN_ID), bytes.fromhex(pub)))
    outs = []
    for o in body.get("outs", []):
        to = o.get("to")
        to_b = bytes.fromhex(pub) if not to else _recipient_bytes(to)
        outs.append(TxOut(o["amount"],
                          to_b, o.get("dst") or CHAIN_ID))
    def _build(ts):
        return Transaction(ins, outs, body.get("remark", "web"),
                           body.get("auth"), chain_id=CHAIN_ID, ts=int(ts))

    def _finalize(tx):
        tx.sign_inputs(priv)

    tx, _tries = CHAIN.grind_xout(_build, ts0=int(time.time() * 1000),
                                 finalize=_finalize)
    return CHAIN.submit(tx) | {"tx": tx.to_json(), "xout_tries": int(_tries)}


def _int_amount(v, *, code="BAD_AMOUNT", field="amount"):
    if isinstance(v, bool) or v is None:
        raise ChainError(f"{field} must be an integer", code=code, http_status=400)
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")) or not v.is_integer():
            raise ChainError(f"{field} must be an integer (got {v!r})",
                             code=code, http_status=400)
        return int(v)
    if isinstance(v, str):
        try:
            return int(v.strip(), 10)
        except ValueError:
            raise ChainError(f"{field} must be an integer (got {v!r})",
                             code=code, http_status=400)
    raise ChainError(f"{field} must be an integer", code=code, http_status=400)


def api_cco(body: dict):
    b = body or {}
    if b.get("signature"):
        return CHAIN.submit_cco_plan(b.get("split"), b.get("cco"),
                                     b.get("signature"),
                                     pair_id=b.get("pair_id"))
    _acct = str(b.get("account") or b.get("from") or "").strip()
    if not _acct:
        raise ChainError("missing account (whose funds to export)",
                         code="BAD_JSON", http_status=400)
    _dst = str(b.get("dst") or "").strip()
    if not _dst:
        raise ChainError("missing dst (target chain id)", code="BAD_JSON", http_status=400)
    _amt = _int_amount(b.get("amount"), code="BAD_JSON")
    _priv = None
    if _acct in ACCOUNTS:
        _priv = ACCOUNTS[_acct]["priv"]
    else:
        _hex = _acct[2:] if _acct.lower().startswith("0x") else _acct
        try:
            _is_pub = len(bytes.fromhex(_hex)) == 65
        except ValueError:
            _is_pub = False
        if not _is_pub and CHAIN.user_master is not None:
            _priv = derive_user_priv(CHAIN.user_master, _acct)
    return CHAIN.build_cco_plan(_acct, _amt, _dst, to=b.get("to"), priv=_priv)


def api_mine(body: dict):
    if body.get("submit") is False:
        _emit(f"[{CHAIN_ID}] note: block production and y submission are decoupled; /mine only builds a local block", flush=True)
    _h0 = len(CHAIN.blocks)
    CHAIN.wait_block_window()
    blk = CHAIN.pack_block()
    if not blk and len(CHAIN.blocks) > _h0:
        try:
            _b = CHAIN.blocks[_h0]
            _hash = _b.hash.hex()
        except Exception:
            _hash = None
        return {"mined": True, "height": _h0, "hash": _hash,
                "submitted_height": int(getattr(CHAIN, "submitted_height", -1)),
                "pending_y": list(CHAIN.pending_y_heights()),
                "note": "the block was produced by the background miner while /mine waited for the window"}
    try:
        CHAIN.auto_reclaim()
        CHAIN.auto_consolidate()
    except Exception as _e:
        _emit(f"[{CHAIN_ID}] automatic sweep/consolidation failed (block production unaffected): {_e}", flush=True)
    if not blk:
        try:
            _pend0 = list(CHAIN.pending_y_heights())
        except Exception:
            _pend0 = []
        _e0 = getattr(CHAIN, "_last_attest_err", None)
        _m0 = "mempool is empty, no block produced"
        if _pend0:
            _m0 += "; %d more blocks awaiting y inclusion (h%s)" % (
                len(_pend0), ",".join(str(x) for x in _pend0[:5]))
            if _e0:
                _m0 += ", last endorsement failed: %s" % str(_e0.get("error"))[:160]
            else:
                _m0 += ", the submit thread will retry later"
        return {"mined": False, "mempool": len(CHAIN.mempool),
                "pending_y": _pend0,
                "submitted_height": int(getattr(CHAIN, "submitted_height", -1)),
                "last_attest_error": _e0,
                "note": _m0}
    _sub = int(getattr(CHAIN, "submitted_height", -1))
    _accepted = _sub >= int(blk.height)
    try:
        _pend = [h for h in CHAIN.pending_y_heights() if h >= int(blk.height)] or []
    except Exception:
        _pend = []
    out = {"mined": True, "height": blk.height, "hash": blk.hash.hex(),
           "header": blk.header(),
           "submitted_height": _sub,
           "submitted": _accepted,
           "y_accepted": _accepted,
           "pending_y": _pend,
           "last_attest_error": getattr(CHAIN, "_last_attest_err", None)}
    if _accepted:
        out["note"] = "block produced and included in y"
    else:
        _why = out["last_attest_error"]
        out["note"] = ("block produced, but not yet included in y (submission is async; false right after a block is normal). "
                       + (f"last endorsement failed: {_why.get('error')}. " if _why else "")
                       + "if it stays in pending_y, the endorsement was not obtained or y is unreachable -- "
                         "the submit thread retries automatically once it is filled in; no need to rebuild the block")
    return out


def api_y_block(self):
    return http_get(CHAIN.y_url.rstrip("/") + "/y_block", _q(self))


def api_header_by_hash(self):
    return http_get(CHAIN.y_url.rstrip("/") + "/header_by_hash", _q(self))


def _signer_key(signer: str):
    if signer in ACCOUNTS:
        return ACCOUNTS[signer]["priv"], ACCOUNTS[signer]["pub"]
    try:
        _b = recipient_from_json(str(signer))
    except ValueError as e:
        raise ChainError(f"invalid signer: {e}", code="UNKNOWN_SIGNER")
    if len(_b) == PUBKEY_BYTES and _b[:1] == b"\x04":
        for _a in ACCOUNTS.values():
            if bytes.fromhex(_a["pub"]) == _b:
                return _a["priv"], _a["pub"]
        raise ChainError(
            f"this node holds no private key for that pubkey ({str(signer)[:16]}...): "
            f"the sender must be a registered account or a userId", code="NO_KEY", http_status=403)
    if CHAIN.user_master is not None:
        return (derive_user_priv(CHAIN.user_master, signer),
                derive_user_pub(CHAIN.user_master, signer).hex())
    raise ChainError(f"unknown signer: {signer}", code="UNKNOWN_SIGNER")


def _decl_json(d: dict) -> dict:
    _off = bool(d.get("offline"))
    amount = _int_amount(d.get("amount"), code="BAD_REQUEST")
    ref = str(d.get("ref") or "")
    if not ref and not _off:
        raise ChainError(
            "an online declaration must give ref (the signature covers it); an offline ticket may omit it -- "
            "it binds to the payer account and the from_id subject picks coins automatically",
            code="BAD_REQUEST", http_status=400)
    to = d.get("addr") or d.get("to") or d.get("dst")
    if not to:
        raise ChainError("the declaration is missing addr (the old names to/dst are still accepted)", code="BAD_REQUEST", http_status=400)
    _to_b = _recipient_bytes(str(to))
    _nonce = None
    if d.get("nonce"):
        try:
            _nonce = bytes.fromhex(str(d["nonce"]))
        except ValueError:
            raise ChainError("nonce must be 16-byte hex (bts6||rand10)",
                             code="DECL_SEQ", http_status=400)
        if len(_nonce) != 16:
            raise ChainError(f"nonce must be 16 bytes (got {len(_nonce)}B)",
                             code="DECL_SEQ", http_status=400)
    elif d.get("seq") is not None or d.get("r") is not None:
        _r = d["r"] if d.get("r") is not None else d["seq"]
        _bts = d.get("bts", d.get("ticket_time"))
        try:
            _nonce = ticket_nonce(
                int(_r),
                int(_bts) if _bts is not None else None)
        except (TypeError, ValueError) as _e:
            raise ChainError(f"invalid offline ticket number parameters (r/seq/bts): {_e}",
                             code="DECL_SEQ", http_status=400)
    _bsig = b""
    if d.get("b_sig"):
        try:
            _bsig = bytes.fromhex(str(d["b_sig"]))
        except ValueError:
            raise ChainError("b_sig must be the hex of a 48-byte BLS signature",
                             code="DECL_QUOTE", http_status=400)
    _bts_out = int(d.get("b_ts") or d.get("bts") or d.get("ticket_time") or 0)
    if _nonce and not _bts_out:
        try:
            _bts_out = int(ticket_nonce_parts(_nonce)[0])
        except ValueError:
            _bts_out = 0
    return {"ref": ref,
            "input_index": int(d.get("input_index", d.get("index", 0)) or 0),
            "src": d.get("src") or CHAIN_ID,
            "addr": _to_b,
            "amount": amount,
            "ts": int(d.get("ts") or d.get("b_ts") or 0),
            "remark": str(d.get("remark") or ""),
            "offline": _off,
            "nonce": _nonce,
            "from_id": str(d.get("from_id") or ""),
            "b_id": str(d.get("b_id") or ""),
            "b_ts": _bts_out,
            "b_sig": _bsig,
            "signature": bytes.fromhex(str(d.get("signature") or ""))}


def api_transfer(body: dict):
    _type = str(body.get("type") or "").strip().lower()
    if not _type:
        _frm = str(body.get("from") or "")
        if addr_is_pubkey_str(_frm):
            _type = "self"
        elif OFFLINE_SEP in _frm:
            _type = "offline"
        else:
            _type = "custodial"
    if _type == "self":
        raise ChainError(
            "declared signatures are not allowed online: for self-held keys use /submit with a signature over the **whole tx**"
            "(txid||H(remark)); for custodial addresses use type=custodial and let the node sign",
            code="DECL_ONLINE_FORBIDDEN", http_status=400)
    if _type == "offline":
        _d = body.get("decl")
        if not _d and body.get("decls"):
            _d = (body.get("decls") or [None])[0]
        if not _d:
            raise ChainError(
                f"type={_type} needs a signed declaration: sign the decl on the client first, then submit it"
                f" (for custodial addresses use type=custodial and let x sign)",
                code="DECL_REQUIRED", http_status=400)
        _is_off = bool(_d.get("offline"))
        if _type == "offline" and not _is_off:
            raise ChainError("a type=offline declaration must carry offline=true (offline ticket)",
                             code="DECL_TYPE_MISMATCH", http_status=400)
        if _type == "self" and _is_off:
            raise ChainError("type=self is an online signature with a self-held key and must not carry offline=true",
                             code="DECL_TYPE_MISMATCH", http_status=400)
        return CHAIN.submit_declarations([_decl_json(_d)],
                                         body.get("remark") or "")

    if body.get("decls"):
        _on = [d for d in body["decls"] if not (d or {}).get("offline")]
        if _on:
            raise ChainError(
                "declared signatures are not allowed online: {decls} only accepts offline tickets with offline=true; "
                "for online use a whole-tx signature (/submit) or a custodial transfer (type=custodial)",
                code="DECL_ONLINE_FORBIDDEN", http_status=400)
        if not isinstance(body["decls"], list):
            raise ChainError("decls must be an array", code="BAD_REQUEST", http_status=400)
        return CHAIN.submit_declarations([_decl_json(d) for d in body["decls"]],
                                         body.get("remark") or "")
    frm, to, amount = body.get("from"), (body.get("addr") or body.get("to")), body.get("amount")
    if not frm or not to or amount is None:
        raise ChainError("from / to / amount required (or decls)",
                         code="BAD_REQUEST", http_status=400)
    amount = _int_amount(amount)
    priv, pub_hex = _signer_key(str(frm))
    return CHAIN.transfer(priv, CHAIN.resolve_owner(str(frm), pub_hex),
                          _recipient_bytes(to),
                          amount, body.get("remark") or "",
                          ref=str(body.get("ref") or ""),
                          offline=bool(body.get("offline")),
                          permit_mode=("declaration" if body.get("offline")
                                       else "full"))


def api_transfer_batch(body: dict):
    b = body or {}
    frm = b.get("from") or b.get("account")
    if not frm:
        raise ChainError("missing from (the sending account)", code="BAD_JSON", http_status=400)
    outs = b.get("to") or b.get("outs") or []
    if not isinstance(outs, list) or not outs:
        raise ChainError("to must be a non-empty array: [{addr, amount}, ...]",
                         code="BAD_JSON", http_status=400)
    _items = []
    for _i, _o in enumerate(outs):
        if not isinstance(_o, dict):
            raise ChainError(f"to[{_i}] must be an object",
                             code="BAD_JSON", http_status=400)
        _amt = _int_amount(_o.get("amount"), code="BAD_JSON",
                           field=f"to[{_i}].amount")
        if _amt <= 0:
            raise ChainError(f"to[{_i}] amount must be a positive integer",
                             code="BAD_AMOUNT", http_status=400)
        _items.append({"addr": _recipient_bytes(str(_o.get("addr") or "")),
                       "amount": _amt})
    priv, pub_hex = _signer_key(str(frm))
    return CHAIN.transfer_batch(
        priv, CHAIN.resolve_owner(str(frm), pub_hex), _items,
        remark=str(b.get("remark") or "batch"))


def api_quote(body: dict):
    to = body.get("addr") or body.get("to")
    amt = body.get("amount")
    if not to or amt is None:
        raise ChainError("to / amount required", code="BAD_REQUEST", http_status=400)

    def _opt_int(k):
        v = body.get(k)
        return None if v in (None, "") else int(v)

    try:
        _rand = body.get("rand", body.get("r"))
        q = CHAIN.make_quote(_recipient_bytes(str(to)), int(amt),
                             bts=_opt_int("bts"),
                             rand=None if _rand in (None, "") else int(_rand),
                             remark=str(body.get("remark") or ""))
    except ValueError as e:
        raise ChainError(f"invalid quote parameters: {e}", code="BAD_REQUEST", http_status=400)
    return {"ok": True, "chain_id": q["chain_id"],
            "to": recipient_to_json(q["addr"]), "amount": q["amount"],
            "bts": q["bts"], "rand": q["rand"], "r": q["rand"],
            "remark": q["remark"],
            "nonce": q["nonce"].hex(), "b_id": q["b_id"],
            "b_sig": q["b_sig"].hex(),
            "b_payload_digest": q["b_payload_digest"].hex(),
            "signature_kind": "bls12-381"}


def api_quote_verify(body: dict):
    q = body.get("quote") or body
    return CHAIN.verify_quote(
        q,
        claim_pub=body.get("bls_pub") or q.get("bls_pub"),
        pinned=body.get("pinned_bls_pub"),
        expect_addr=body.get("expect_addr"),
        expect_amount=body.get("expect_amount"),
        payer=body.get("payer"))


def api_offline_issue(body: dict):
    _h = str((body or {}).get("handle") or "").strip()
    if not _h:
        raise ChainError("handle required (the offline account handle)", code="BAD_REQUEST",
                         http_status=400)
    return CHAIN.issue_offline_key(
        _h, int((body or {}).get("expiry_height") or 0),
        main=(body or {}).get("main"), prev=(body or {}).get("prev"))


def api_offline_renew(body: dict):
    b = body or {}
    if not b.get("signature"):
        return CHAIN.build_offline_renew(b.get("account") or b.get("handle"),
                                         to_addr=b.get("to"))
    return CHAIN.submit_offline_renew(b.get("tx"), b.get("signature"))


def api_offline_accounts(self):
    q = _q(self)
    return CHAIN.offline_acct_status(handle=q.get("account"))


def api_offline_reclaim(body: dict):
    try:
        n = int((body or {}).get("max_txs", 8) or 8)
    except (TypeError, ValueError):
        raise ChainError("max_txs must be an integer", code="BAD_REQUEST", http_status=400)
    return CHAIN.reclaim_expired(max_txs=n)


def api_accounts(self):
    q = _q(self)
    return CHAIN.accounts(account=q.get("account"),
                          hist=_int_q(q, "history", CHAIN.acct_hist_keep))


def api_consolidate(body: dict):
    try:
        n = int((body or {}).get("max_txs", 8) or 8)
    except (TypeError, ValueError):
        raise ChainError("max_txs must be an integer", code="BAD_REQUEST", http_status=400)
    return CHAIN.consolidate(max_txs=n)


def api_import(body: dict):
    try:
        r = CHAIN.import_cco(body or {})
    except Exception as e:
        return ({"ok": False, "error": str(e),
                 "code": getattr(e, "code", "IMPORT_REJECTED"),
                 "type": type(e).__name__, "retryable": False}, 400)
    if not r.get("ok"):
        r.setdefault("code", "IMPORT_REJECTED")
        return (r, 400)
    return r


def api_sync(body: dict):
    rep = CHAIN.sync_from_y() or {}
    if rep.get("error"):
        return ({"ok": False, "error": rep["error"], "code": "UPSTREAM_UNREACHABLE",
                 "type": "SyncError", "retryable": True}, 503)
    CHAIN._sync_ok = True
    return {"ok": True, **rep}


def _auth_headers():
    tok = str(CFG["params"].get("auth_token")
              or os.environ.get("DEMO_AUTH_TOKEN") or "")
    return {"X-Auth-Token": tok} if tok else None


def api_authorize(body: dict):
    r = http_post(CHAIN.y_url.rstrip("/") + "/authorize", body,
                  headers=_auth_headers())
    if isinstance(r, dict) and r.get("leaf"):
        r = {"ok": True, **r}
        r.setdefault("payload", (r.get("auth") or {}).get("payload"))
    return r


def api_auth_query(self):
    from urllib.parse import parse_qs, urlparse
    q = parse_qs(urlparse(self.path).query)
    h = (q.get("hash") or [""])[0]
    return http_get(CHAIN.y_url.rstrip("/") + "/auth", {"hash": h})


def api_resync(body: dict):
    done, left = CHAIN.retry_pending_y()
    return {"retried": done, "left": left,
            "pending": CHAIN.pending_y_heights()}


def check_y_gap() -> bool:
    try:
        CHAIN._y_query("/state", {})
        return True
    except Exception:
        return False


def _push_loop():
    while True:
        time.sleep(5)
        try:
            r = CHAIN.push_ccos()
            if r.get("sent"):
                _emit(f"[{CHAIN_ID}] pushed {r['sent']} cross-chain outputs this round", flush=True)
        except Exception as e:
            _emit(f"[{CHAIN_ID}] cross-chain push raised: {e}", flush=True)


def _y_resync_loop():
    checked = False
    tick = 0
    while True:
        time.sleep(5)
        tick += 1
        try:
            if not checked:
                checked = check_y_gap()
            if not CHAIN._sync_ok:
                CHAIN.retry_crosschain_sync()
            if not CHAIN.registered and not CHAIN.reg_blocked:
                _r = CHAIN.register()
                if _r.get("ok"):
                    _emit(f"[{CHAIN_ID}] registered with y ({_r.get('url', '')})", flush=True)
                elif _r.get("code") == "CHAIN_URL_CONFLICT":
                    _emit(f"[{CHAIN_ID}] ✗ {_r.get('error')}", flush=True)
            if CHAIN.pending_y_heights():
                done, left = CHAIN.retry_pending_y()
                if done:
                    _emit(f"[{CHAIN_ID}] backfilled {done} blocks, {left} left", flush=True)
        except Exception as e:
            _emit(f"[{CHAIN_ID}] backfill thread raised: {e}", flush=True)


def _claim_sweep_loop():
    while True:
        try:
            r = CHAIN.sweep_pending_claims()
            if r.get("claimed") or r.get("failed"):
                _emit(f"[{CHAIN_ID}] CCI self-heal: landed {r['claimed']}, "
                      f"{r['pending']} pending, {r['failed']} failed "
                      f"({r['checked']} scanned)", flush=True)
                for e in (r.get("errors") or [])[:3]:
                    _emit(f"[{CHAIN_ID}]   ✗ {e['utxo']}:{e['error']}", flush=True)
        except Exception as e:
            _emit(f"[{CHAIN_ID}] CCI self-heal raised: {e}", flush=True)
        time.sleep(20)


ROUTES = {
    ("GET", "/"): lambda self: asset("x_index.html"),
    ("GET", "/state"): api_state,
    ("GET", "/utxos"): api_utxos,
    ("GET", "/tx"): api_tx,
    ("GET", "/txs"): api_txs,
    ("GET", "/spv"): api_spv,
    ("GET", "/auth"): api_auth_query,
    ("GET", "/ref"): api_ref,
    ("POST", "/import"): lambda self, b: api_import(b),
    ("GET", "/y_block"): api_y_block,
    ("GET", "/header_by_hash"): api_header_by_hash,
    ("GET", "/headers"): api_headers,
    ("GET", "/blocks"): api_blocks,
    ("GET", "/healthz"): api_healthz,
    ("GET", "/identity"): api_identity,
    ("POST", "/submit"): lambda self, b: api_submit(b),
    ("POST", "/transfer"): lambda self, b: api_transfer(b),
    ("POST", "/transfer/batch"): lambda self, b: api_transfer_batch(b),
    ("POST", "/quote"): lambda self, b: api_quote(b),
    ("POST", "/quote/verify"): lambda self, b: api_quote_verify(b),
    ("POST", "/offline/issue"): lambda self, b: api_offline_issue(b),
    ("GET", "/offline/accounts"): api_offline_accounts,
    ("POST", "/offline/renew"): lambda self, b: api_offline_renew(b),
    ("POST", "/offline/reclaim"): lambda self, b: api_offline_reclaim(b),
    ("GET", "/accounts"): api_accounts,
    ("POST", "/consolidate"): lambda self, b: api_consolidate(b),
    ("POST", "/cco"): lambda self, b: api_cco(b),
    ("POST", "/mine"): lambda self, b: api_mine(b),
    ("POST", "/sync"): lambda self, b: api_sync(b),
    ("POST", "/authorize"): lambda self, b: api_authorize(b),
    ("POST", "/register"): lambda self, b: CHAIN.register(),
    ("POST", "/resync"): lambda self, b: api_resync(b),
}
for (_m, _p), _h in list(ROUTES.items()):
    if _p != "/":
        ROUTES[(_m, "/v1" + _p)] = _h


def _miner_loop():
    while CHAIN.block_interval > 0:
        time.sleep(min(1.0, max(0.2, CHAIN.block_interval / 3)))
        try:
            CHAIN.auto_reclaim()
            CHAIN.auto_consolidate()
        except Exception as _e:
            _emit(f"[{CHAIN_ID}] automatic sweep/consolidation failed (block production unaffected): {_e}", flush=True)
        with CHAIN._lock:
            if not CHAIN.mempool or CHAIN.mempool_since is None:
                continue
            waited = time.time() - CHAIN.mempool_since
            if waited < CHAIN.block_interval:
                continue
        try:
            blk = CHAIN.pack_block()
        except Exception as _e:
            _emit(f"[{CHAIN_ID}] ⚠ block production failed (block rolled back, retrying after {2.0}s): "
                  f"{type(_e).__name__}: {_e}", flush=True)
            time.sleep(2.0)
            continue
        if blk is not None:
            _emit(f"[{CHAIN_ID}] periodic block h{blk.height} ({len(blk.txs)} txs)",
                  flush=True)


def main():
    _emit(f"[{CHAIN_ID}] port={PORT}  y={CHAIN.y_url}  self={CHAIN.self_url}")
    _emit(f"[{CHAIN_ID}] data dir={PATHS['data_root']}")
    if PATHS.get("zk_exe"):
        _emit(f"[{CHAIN_ID}] zk_binius={PATHS['zk_exe']}")
    _emit(f"[{CHAIN_ID}] y pubkey (public, verifies mint/burn authorizations): {CHAIN.y_pubkey.hex()[:24]}...")
    _pending = CHAIN.pending_y_heights()
    if _pending:
        _emit(f"[{CHAIN_ID}] note: {len(_pending)} blocks await y inclusion"
              f" (h{_pending[0]}...h{_pending[-1]}); the background will backfill them", flush=True)
    threading.Thread(target=_y_resync_loop, daemon=True).start()
    threading.Thread(target=_push_loop, daemon=True).start()
    threading.Thread(target=_claim_sweep_loop, daemon=True).start()
    if CHAIN.submit_lag_m > 0:
        _emit(f"[{CHAIN_ID}] submit thread: backfills once it lags {CHAIN.submit_lag_m} blocks behind the tip",
              flush=True)
    threading.Thread(target=CHAIN._submit_loop, daemon=True).start()
    try:
        _reg = CHAIN.register()
        if _reg.get("ok"):
            _emit(f"[{CHAIN_ID}] registered with y ({_reg.get('url', '')})", flush=True)
        elif _reg.get("code") == "CHAIN_URL_CONFLICT":
            _emit(f"[{CHAIN_ID}] ✗ {_reg.get('error')}", flush=True)
    except Exception as _e:
        _emit(f"[{CHAIN_ID}] registration with y failed (the background retries): {_e}", flush=True)
    if CHAIN.block_interval > 0:
        _emit(f"[{CHAIN_ID}] block policy: pack {CHAIN.block_interval:g}s after the first tx"
              f" (/mine still produces a block immediately)")
        threading.Thread(target=_miner_loop, daemon=True).start()
    serve(PORT, ROUTES, CFG["node"].get("bind_host") or "0.0.0.0",
          internal_only={"/import", "/resync", "/ref",
                         "/mine",
                         "/y_block", "/header_by_hash"})


if __name__ == "__main__":
    main()
