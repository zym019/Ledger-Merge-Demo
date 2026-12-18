
import collections
import json
import os
import secrets
import signal
import threading
import time
from urllib.parse import parse_qs, urlparse

import config as C
from zkcore import zkp
from zkcore import step_xaddr as SXA
from zkcore.merkle import (build_tree_sparse, compute_path_sparse,
                             zero_subtree_root, blake3_compress)
from model import (chain_elem, elem_of, slot_hex, u64_elem,
                   Transaction, block_header_hash_hex, canonical, fq_bytes,
                   fq_hex, fq_str, fq_to_hex, blake3_hash, serve,
                   mark_digest, y_block_header_hash_hex, y_included_leaf,
                   y_block_digest, TS_MAX_SKEW, auth_hash_of)
from secp256k1 import sign, verify
from storage import Storage, check_schema


def y_state_digest(state: dict, legacy: bool = False) -> str:
    from model import blake3_bytes_hex
    _lv = int(legacy or 0)
    _old = (_lv == 1)
    chains = state.get("chains") or {}
    parts = [
        "y_state_v1",
        "chains=" + ";".join(
            f"{c}|{d.get('url')}|{d.get('last_height')}"
            for c, d in sorted(chains.items())),
        "utxo_root=" + ";".join(
            f"{c}|{r}" for c, r in sorted((state.get("utxo_root") or {}).items())),
        "xout_root=" + ";".join(
            f"{c}|{r}" for c, r in sorted((state.get("xout_root") or {}).items())),
        "xin_root=" + ";".join(
            f"{c}|{r}" for c, r in sorted((state.get("xin_root") or {}).items())),
        "balance=" + ";".join(
            f"{c}|{r}" for c, r in sorted((state.get("balance") or {}).items())),
        "next_idx=" + ";".join(
            f"{c}|{r}" for c, r in sorted((state.get("next_idx") or {}).items())),
        "spent_nonces=" + ";".join(sorted(state.get("spent_nonces") or [])),
        *([] if _old else [
            "spent_auths=" + ";".join(sorted(state.get("spent_auths") or []))]),
        "tree_y_roots=" + (str(len(TREE_Y_ROOTS)) if _old
                           else f"{len(TREE_Y_ROOTS)}:{_ROOTS_DIGEST or '-'}"),
        "pending=" + ";".join(
            (f"{e.get('chain_id')}|{e.get('height')}" if _old
             else f"{e.get('chain_id')}|{e.get('height')}|{_pending_hdr_sig(e)}")
            for e in sorted(state.get("pending") or [],
                            key=lambda x: (str(x.get("chain_id")), int(x.get("height", 0))))),
        *([] if _lv else [
            "auth_root=" + ";".join(
                f"{c}|{r}" for c, r in sorted((state.get("auth_root") or {}).items()))]),
    ]
    return blake3_bytes_hex("|".join(parts).encode())


def _pending_hdr_sig(entry: dict) -> str:
    _h = entry.get("header") or {}
    try:
        return block_header_hash_hex(
            {k: _h[k] for k in ("chain_id", "height", "prev", "txroot", "ts")})
    except Exception:
        return "bad-hdr"


def y_state_binding(state: dict, tip_hash_hex: str) -> str:
    from model import blake3_bytes_hex
    d = state.get("state_digest") or y_state_digest(state)
    return blake3_bytes_hex(f"y_binding|{d}|{tip_hash_hex}".encode())

CFG = C.load(os.environ.get("DEMO_CONFIG"))
_MODE = C.proof_mode(CFG)
try:
    PATHS = C.check_paths(CFG)
except C.PathCheckError as _e:
    print(f"[{CFG['node']['id']}] {_e}", flush=True)
    raise SystemExit(2)
Y = CFG["node"]
TEE_PUBKEYS = dict((CFG.get("tee") or {}).get("bls_pubkeys") or {})
Y_PRIV = CFG["node_priv"]
Y_PUB = CFG["node_pubkey_bytes"]

STORE = Storage(Y["data_root"], data_prefix="b")

import proof_store
proof_store.set_data_dir(STORE.data_dir)

MAX_ENTRIES = 1 << SXA.YDEPTH
BLOCK_INTERVAL = float(CFG["params"].get("block_interval_sec", 0) or 0)

AUTH_RESERVE = 16
AUTHS = {}
AUTH_PENDING = []


def _split_block_slots(n_x_ready: int, n_auth_ready: int) -> tuple:
    cap = MAX_ENTRIES
    reserve = max(0, min(n_auth_ready, AUTH_RESERVE))
    n_x = max(0, min(n_x_ready, cap - reserve))
    n_auth = max(0, min(n_auth_ready, cap - n_x))
    return n_x, n_auth


def auth_files_for(y_height: int) -> list:
    out, j, d = [], 0, STORE.data_dir
    while True:
        p = os.path.join(d, f"auth{y_height}_{j}.json")
        if not os.path.exists(p):
            break
        with open(p, encoding="utf-8") as f:
            out.append(json.load(f))
        j += 1
    return out


SRC = {}
XHH_INDEX = {}


def _src_put(ch, ht, entry: dict) -> None:
    SRC[(ch, ht)] = entry
    _xhh = str(entry.get("x_header_hash") or "").lower()
    if _xhh:
        XHH_INDEX[_xhh] = (ch, ht)


CHAINS = {}
UTXO_ROOT = {}
XOUT_ROOT = {}
XIN_ROOT = {}
AUTH_ROOT = {}
BALANCE = {}
TEE_SC = {}
NEXT_IDX = {}
PENDING = []
PENDING_SINCE = None
_LOCK = threading.RLock()
Y_BLOCKS = []
_REBUILT_ROOTS = {}
SPENT_AUTHS = set()
SPENT_NONCES = set()

EMPTY_UTXO_ROOT = fq_to_hex(SXA.empty_trees()[2]["root"])
EMPTY_XOUT_ROOT = fq_to_hex(SXA.empty_trees()[0]["root"])
EMPTY_XIN_ROOT = fq_to_hex(SXA.empty_trees()[1]["root"])
EMPTY_AUTH_ROOT = EMPTY_XOUT_ROOT
EMPTY_TREE_Y_ROOT = fq_to_hex(SXA.empty_trees()[3]["root"])
EMPTY_TX_ROOT = fq_to_hex(build_tree_sparse({}, SXA.TXDEPTH)["root"])


TREE_Y_LEAVES = {}
TREE_Y_HASH_IDX = {}


def _ty_idx_put(idx, leaf_hex) -> None:
    TREE_Y_HASH_IDX[str(leaf_hex).lower()] = int(idx)
TREE_Y_ROOT = None
TREE_Y_ROOT_INDEX = {}
TREE_Y_TREE = None
from zkcore.hashing import HASH_BYTES
ZERO_HEX = "00" * HASH_BYTES
HASH_HEX_LEN = HASH_BYTES * 2

TREE_Y_ROOTS = []


def _tree_y_rebuild():
    global TREE_Y_ROOT, TREE_Y_TREE
    leaves = {}
    for b in Y_BLOCKS:
        leaves[int(b["height"])] = fq_hex(b["hash"])
    tree = build_tree_sparse(leaves, SXA.TREE_Y_DEPTH)
    TREE_Y_TREE = tree
    TREE_Y_LEAVES.clear()
    TREE_Y_LEAVES.update(leaves)
    TREE_Y_HASH_IDX.clear()
    for _i, _lf in leaves.items():
        _ty_idx_put(_i, fq_to_hex(_lf))
    TREE_Y_ROOT = tree["root"]
    _tree_y_record()
    return TREE_Y_ROOT


def _tree_y_append(h: int, leaf_hex: str, persist: bool = True):
    global TREE_Y_ROOT, TREE_Y_TREE
    depth = SXA.TREE_Y_DEPTH
    idx = int(h)
    if TREE_Y_TREE is None or idx != len(TREE_Y_LEAVES) \
            or idx >= len(Y_BLOCKS):
        return _tree_y_rebuild()
    t = TREE_Y_TREE
    leaf = fq_hex(leaf_hex) if not isinstance(leaf_hex, int) else leaf_hex
    t["leaves"][idx] = leaf
    t["nodes"][(0, idx)] = leaf
    t.setdefault("occ", set()).update((lv, idx >> lv) for lv in range(depth + 1))
    cur, i = leaf, idx
    for lv in range(depth):
        sib = t["nodes"].get((lv, i ^ 1))
        if sib is None:
            sib = zero_subtree_root(lv)
        cur = blake3_compress(sib, cur) if (i & 1) else blake3_compress(cur, sib)
        i >>= 1
        t["nodes"][(lv + 1, i)] = cur
    t["root"] = cur
    TREE_Y_ROOT = cur
    TREE_Y_LEAVES[idx] = fq_hex(leaf_hex)
    _ty_idx_put(idx, fq_to_hex(TREE_Y_LEAVES[idx]))
    _tree_y_record(idx)
    if persist:
        _tree_y_roots_append(idx, fq_to_hex(cur))
    return cur


def _tree_y_verify_full():
    _inc = TREE_Y_ROOT
    _full = _tree_y_rebuild()
    TREE_Y_ROOT_INDEX.clear()
    for _i, _r in enumerate(TREE_Y_ROOTS):
        TREE_Y_ROOT_INDEX[_r] = _i
    if _inc is not None and fq_to_hex(_inc) != fq_to_hex(_full):
        raise ValueError(
            f"[{Y['id']}] tree_y incremental result does not match the full rebuild: "
            f"{fq_to_hex(_inc)[:16]}... != {fq_to_hex(_full)[:16]}..., loading stopped")
    return _full


def _tree_y_record(h=None):
    if h is None:
        h = len(Y_BLOCKS) - 1
    if h < 0:
        return
    _rh = fq_to_hex(TREE_Y_ROOT)
    if h < len(TREE_Y_ROOTS):
        TREE_Y_ROOTS[h] = _rh
    elif h == len(TREE_Y_ROOTS):
        TREE_Y_ROOTS.append(_rh)
    else:
        return
    TREE_Y_ROOT_INDEX[_rh] = h


_TREE_Y_ROOTS_PATH = os.path.join(STORE.root, "tree_y_roots.jsonl")
_TREE_Y_ROOTS_DIGEST_PATH = os.path.join(STORE.root, "tree_y_roots.digest")
_ROOTS_SYNCED = False
_ROOTS_DIGEST = None


def _tree_y_roots_digest(roots):
    d = int(0)
    for r in roots:
        d = blake3_compress(d, slot_hex(r))
    return fq_to_hex(d)


def _tree_y_roots_write_digest(count, digest_hex):
    tmp = _TREE_Y_ROOTS_DIGEST_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(f"{int(count)} {digest_hex}\n")
    os.replace(tmp, _TREE_Y_ROOTS_DIGEST_PATH)


def _tree_y_roots_dump_all():
    global _ROOTS_SYNCED, _ROOTS_DIGEST
    tmp = _TREE_Y_ROOTS_PATH + ".tmp"
    d = int(0)
    with open(tmp, "w", encoding="utf-8") as f:
        for i, r in enumerate(TREE_Y_ROOTS):
            f.write(f"{i} {r}\n")
            d = blake3_compress(d, slot_hex(r))
    os.replace(tmp, _TREE_Y_ROOTS_PATH)
    _ROOTS_DIGEST = fq_to_hex(d)
    _tree_y_roots_write_digest(len(TREE_Y_ROOTS), _ROOTS_DIGEST)
    _ROOTS_SYNCED = True


def _tree_y_roots_append(h, root_hex):
    global _ROOTS_DIGEST
    if not _ROOTS_SYNCED or _ROOTS_DIGEST is None:
        _tree_y_roots_dump_all()
        return
    with open(_TREE_Y_ROOTS_PATH, "a", encoding="utf-8") as f:
        f.write(f"{int(h)} {root_hex}\n")
    _ROOTS_DIGEST = fq_to_hex(blake3_compress(slot_hex(_ROOTS_DIGEST),
                                              slot_hex(root_hex)))
    _tree_y_roots_write_digest(len(TREE_Y_ROOTS), _ROOTS_DIGEST)


def _tree_y_roots_rebuild_all():
    global TREE_Y_TREE, TREE_Y_ROOT
    TREE_Y_TREE = build_tree_sparse({}, SXA.TREE_Y_DEPTH)
    TREE_Y_ROOT = TREE_Y_TREE["root"]
    TREE_Y_LEAVES.clear()
    TREE_Y_ROOTS.clear()
    TREE_Y_ROOT_INDEX.clear()
    for _h, _b in enumerate(Y_BLOCKS):
        _tree_y_append(_h, _b["hash"], persist=False)
    _tree_y_roots_dump_all()


def _tree_y_roots_read(n_expected):
    try:
        roots = []
        with open(_TREE_Y_ROOTS_PATH, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                h, _, r = line.partition(" ")
                if int(h) != len(roots) or len(r) != HASH_HEX_LEN:
                    return None
                roots.append(r)
        with open(_TREE_Y_ROOTS_DIGEST_PATH, encoding="utf-8") as f:
            _c, _d = f.read().split()
    except (OSError, ValueError):
        return None
    if int(_c) != len(roots) or len(_d) != HASH_HEX_LEN or len(roots) != n_expected:
        return None
    if _tree_y_roots_digest(roots) != _d:
        return None
    return roots, _d


_FAST_MIN_BLOCKS = 20000


def _tree_y_fast_enabled():
    _v = os.environ.get("Y_VERIFY_TREE_Y", "")
    if _v in ("1", "true", "True", "yes"):
        return False
    if os.environ.get("Y_TREE_Y_FAST", "") in ("1", "true", "True", "yes"):
        return True
    return len(Y_BLOCKS) >= _FAST_MIN_BLOCKS


_HEX_RE = __import__("re").compile(r"^[0-9a-fA-F]{" + str(HASH_BYTES * 2) + r"}$")


def tree_y_root_hex() -> str:
    if TREE_Y_ROOT is None:
        _tree_y_rebuild()
    return fq_to_hex(TREE_Y_ROOT)


def tree_y_path_by_hash(hh: str):
    _h = str(hh or "").strip().lower()
    if not _h:
        return None
    idx = TREE_Y_HASH_IDX.get(_h)
    if idx is None:
        return None
    ty = tree_y_path_for_height(idx)
    if not ty:
        return None
    sibs, _bits = ty
    blk = Y_BLOCKS[idx] if 0 <= idx < len(Y_BLOCKS) else None
    out = {"exists": True, "y_height": int(idx), "leaf": _h,
           "tree_y_root": tree_y_root_hex(),
           "tree_y_siblings": [fq_to_hex(x) for x in sibs]}
    if blk is not None:
        out["y_header"] = {"chain_id": blk["chain_id"], "height": blk["height"],
                           "prev": blk["prev"], "root_y": blk.get("root_y"),
                           "ts": blk.get("ts"), "hash": blk["hash"]}
    return out


def tree_y_root_for_query():
    return tree_y_root_hex() if Y_BLOCKS else None


def tree_y_roots_accepted() -> list:
    return list(TREE_Y_ROOTS)


def tree_y_root_height(root_hex) -> int:
    h = str(root_hex or "").lower()
    if not h or len(h) != HASH_HEX_LEN:
        return -1
    return int(TREE_Y_ROOT_INDEX.get(h, -1))


def tree_y_path_for_height(h: int):
    if TREE_Y_ROOT is None or TREE_Y_TREE is None:
        _tree_y_rebuild()
    if int(h) not in TREE_Y_LEAVES:
        return None
    return compute_path_sparse(int(h), TREE_Y_TREE)


def _slot_hex_norm(h):
    b = bytes.fromhex(h)
    if len(b) != HASH_BYTES:
        raise ValueError(f"a field element hex must be {HASH_BYTES} bytes: {len(b)}")
    return b.hex()


def _y_leaves(headers: list, auths: list = ()) -> dict:
    _cap = 1 << SXA.YDEPTH
    if len(headers) > _cap:
        raise ValueError(
            f"root_y has too few leaf slots: {len(headers)} x headers > 2^{SXA.YDEPTH}={_cap}")
    leaves = {i: SXA.y_included_leaf_fq(h) for i, h in enumerate(headers)}
    for a in (auths or []):
        _idx = int(a["index"])
        if not (0 <= _idx < _cap):
            raise ValueError(f"auth leaf slot out of range: {_idx} (capacity 0..{_cap - 1})")
        if _idx in leaves:
            raise ValueError(
                f"auth leaf slot {_idx} is already taken by an x header (this block has {len(headers)} entries + "
                f"{len(auths)} authorizations > 2^{SXA.YDEPTH}={_cap}) -- "
                "reduce the entries per block or raise YDEPTH")
        _lf = a["leaf"]
        leaves[_idx] = slot_hex(_lf) if isinstance(_lf, str) else int(_lf)
    return leaves


def included_root_hex(headers: list, auths: list = ()) -> str:
    tree = build_tree_sparse(_y_leaves(headers, auths), SXA.YDEPTH)
    return fq_to_hex(tree['root'])


def _proof_z0(proof: dict):
    s = (proof or {}).get("snark") or {}
    if "z0_hex" in s and len(s["z0_hex"]) >= SXA.Z_LEN:
        return [_slot_hex_norm(h) for h in s["z0_hex"][:SXA.Z_LEN]]
    z = (proof or {}).get("z0")
    if isinstance(z, list) and len(z) >= SXA.Z_LEN:
        return list(z[:SXA.Z_LEN])
    return None


def _inclusion_impl(query: dict):
    def _one(v):
        if isinstance(v, (list, tuple)):
            return v[0] if v else ""
        return v if v is not None else ""
    ch, ht = _one(query.get("chain_id", "")), _one(query.get("height", ""))
    try:
        ht = int(ht)
    except (TypeError, ValueError):
        return None
    for blk in Y_BLOCKS:
        entries = blk.get("entries", [])
        for i, e in enumerate(entries):
            hdr = e["header"]
            if hdr["chain_id"] == ch and int(hdr["height"]) == ht:
                headers = [x["header"] for x in entries]
                tree = build_tree_sparse(
                    _y_leaves(headers, blk.get("auths") or []), SXA.YDEPTH)
                root = tree['root']
                sibs, _ = compute_path_sparse(i, tree)
                ty_path = tree_y_path_for_height(blk["height"])
                ty_sibs, _ = ty_path if ty_path else ([], [])
                return {"exists": True, "y_height": blk["height"],
                        "included_root": fq_to_hex(root), "index": i,
                        "siblings": [fq_to_hex(s) for s in sibs],
                        "header_hash": block_header_hash_hex(
                            {k: hdr[k] for k in ("chain_id", "height", "prev", "txroot", "ts")}),
                        "mark": hdr.get("mark"),
                        "src_header": hdr,
                        "y_header": {"chain_id": blk["chain_id"], "height": blk["height"],
                                     "prev": blk["prev"], "root_y": blk.get("root_y"),
                                     "ts": blk.get("ts"),
                                     "hash": blk["hash"],
                                     "included_root": blk.get("included_root"),
                                     "n_included": blk.get("n_included")},
                        "y_tee": blk.get("y_tee"),
                        "tree_y_root": tree_y_root_for_query(),
                        "tree_y_siblings": [fq_to_hex(s) for s in ty_sibs]}
    return {"exists": False}


def auth_inclusion_impl(query: dict):
    _one = lambda v: (v[0] if isinstance(v, (list, tuple)) and v else v) or ""
    h = str(_one(query.get("hash", ""))).strip().lower()
    if not h:
        return {"exists": False, "status": "missing hash"}
    rec = AUTHS.get(h)
    if not rec:
        for p in AUTH_PENDING:
            if fq_to_hex(auth_hash_of({"payload": p})) == h:
                return {"exists": False, "status": "pending"}
        return {"exists": False, "status": "unknown"}
    blk = Y_BLOCKS[rec["y_height"]] if 0 <= int(rec["y_height"]) < len(Y_BLOCKS) else None
    if blk is None:
        return {"exists": False, "status": "pending"}
    headers = [e["header"] for e in blk.get("entries", [])]
    tree = build_tree_sparse(_y_leaves(headers, blk.get("auths") or []), SXA.YDEPTH)
    sibs, _ = compute_path_sparse(rec["index"], tree)
    ty = tree_y_path_for_height(rec["y_height"])
    ty_sibs = (ty[0] if ty else [])
    return {"exists": True, "y_height": rec["y_height"], "index": rec["index"],
            "leaf": h,
            "root_y": fq_to_hex(tree['root']),
            "siblings": [fq_to_hex(s) for s in sibs],
            "auth": {"payload": rec["payload"]},
            "y_header": {"chain_id": blk["chain_id"], "height": blk["height"],
                         "prev": blk["prev"], "root_y": blk.get("root_y"),
                         "ts": blk.get("ts"), "hash": blk["hash"]},
            "y_tee": blk.get("y_tee"),
            "tree_y_root": tree_y_root_for_query(),
            "tree_y_siblings": [fq_to_hex(s) for s in ty_sibs]}


def _get_auth(self):
    q = parse_q(self)
    if q.get("hash"):
        return auth_inclusion_impl(q)
    return {"pubkey": Y_PUB.hex(),
            "auth_reserve": AUTH_RESERVE,
            "entries_per_block": MAX_ENTRIES,
            "onchain": len(AUTHS), "pending": len(AUTH_PENDING)}


def _get_inclusion(self):
    return _inclusion_impl(parse_q(self)) or {"exists": False}


def chain_seq(chain_id: str) -> int:
    return CHAINS.get(chain_id, {}).get("last_height", -1)


def y_block_height_by_hash(h: str):
    for b in Y_BLOCKS:
        if b["hash"] == h:
            return b["height"]
    return None


def pack_y_block(entries: list):
    height = len(Y_BLOCKS)
    for j, e in enumerate(entries):
        _src0 = SRC.get((e["chain_id"], e["height"])) or {}
        _want_hh = str(_src0.get("x_header_hash") or "").lower()
        if _want_hh:
            try:
                _got_hh = block_header_hash_hex(
                    {k: e["header"][k] for k in
                     ("chain_id", "height", "prev", "txroot", "ts")})
            except (KeyError, TypeError) as _e:
                raise ValueError(
                    f"pending entry header is missing fields or malformed: {e.get('chain_id')} "
                    f"h{e.get('height')} ({_e}) => refusing to seal")
            if _got_hh != _want_hh:
                raise ValueError(
                    f"pending entry header was modified: {e['chain_id']} h{e['height']} "
                    f"recomputed {_got_hh[:12]}... != accepted {_want_hh[:12]}... => refusing to seal")
        _tmp = STORE.tmp_entry_path(e["chain_id"], e["height"])
        if os.path.exists(_tmp):
            os.replace(_tmp, STORE.tx_path(height, j))
        else:
            STORE.save_entry(height, j, {"header": e["header"],
                                         "x_header_hash": e.get("x_header_hash"),
                                         "chain_url": e.get("chain_url", ""),
                                         "auth_nonces": e.get("auth_nonces") or [],
                                         "auth_hashes": e.get("auth_hashes") or []})
        proof_store.finalize_name(e["chain_id"], e["height"], height, j)
        _src = SRC.get((e["chain_id"], e["height"]))
        if _src is not None:
            _src["y_height"] = height
            _src["entry_index"] = j
    _cap = MAX_ENTRIES
    _, _n_auth = _split_block_slots(len(entries), len(AUTH_PENDING))
    _batch = AUTH_PENDING[:_n_auth]
    if len(entries) + len(_batch) > _cap:
        raise ValueError(
            f"y block has too few leaf slots: {len(entries)} entries + {len(_batch)} authorizations > "
            f"2^{SXA.YDEPTH}={_cap} (raise YDEPTH)")
    auth_recs = []
    for j, p in enumerate(_batch):
        _leaf = fq_to_hex(auth_hash_of({"payload": p}))
        _idx = SXA.auth_slot_index(j)
        rec = {"op": p["op"], "chain_id": p["chain_id"],
               "amount": int(p["amount"]), "expiry_height": int(p["expiry_height"]),
               "nonce": p["nonce"], "ts": int(p.get("ts", 0) or 0),
               "leaf": _leaf, "y_height": height, "index": _idx}
        STORE.save_named(f"auth{height}_{j}.json", rec)
        auth_recs.append({"leaf": _leaf, "index": _idx, "payload": p})
    leaves = [y_included_leaf(e["header"]).hex() for e in entries]
    included_root = included_root_hex([e["header"] for e in entries], auth_recs)
    prev = Y_BLOCKS[-1]["hash"] if Y_BLOCKS else ZERO_HEX
    _prev_ts = int(Y_BLOCKS[-1].get("ts", 0)) if Y_BLOCKS else 0
    core = {"chain_id": Y["id"], "height": height, "prev": prev,
            "root_y": included_root, "ts": max(int(time.time()), _prev_ts)}
    blk = dict(core)
    blk["hash"] = y_block_header_hash_hex(core)
    blk["n_included"] = len(entries)
    blk["included_root"] = included_root
    blk["entries"] = [{"chain_id": e["chain_id"], "height": e["height"],
                       "header": e["header"],
                       "chain_url": e.get("chain_url", "")} for e in entries]
    blk["leaves"] = leaves
    blk["auths"] = auth_recs
    blk["n_auths"] = len(auth_recs)
    if _batch:
        del AUTH_PENDING[:len(_batch)]
    blk["y_tee"] = _sign_y_header(core)
    Y_BLOCKS.append(blk)
    _tree_y_append(height, blk["hash"])
    for _rec, _p in zip(auth_recs, _batch):
        AUTHS[_rec["leaf"]] = {
            "y_height": height, "index": _rec["index"],
            "payload": {k: _p[k] for k in ("op", "chain_id", "amount",
                                           "expiry_height", "nonce")}}
    STORE.save_header(core | {"hash": blk["hash"],
                              "y_tee": blk.get("y_tee")})
    return blk




def flush_pending():
    with _LOCK:
        return _flush_pending_locked()


def _sign_y_header(core: dict):
    msg = y_block_digest(dict(core))
    return {"alg": "secp256k1", "pubkey": Y_PUB.hex(),
            "sig": sign(Y_PRIV, msg).hex()}


def _flush_pending_locked(force=False):
    global PENDING, PENDING_SINCE
    if not PENDING and not AUTH_PENDING:
        return len(Y_BLOCKS)
    if not force and BLOCK_INTERVAL > 0:
        if PENDING_SINCE is None or \
                time.time() - PENDING_SINCE < BLOCK_INTERVAL:
            return len(Y_BLOCKS)
    while PENDING or AUTH_PENDING:
        _n_x, _n_auth = _split_block_slots(len(PENDING), len(AUTH_PENDING))
        batch = PENDING[:_n_x]
        if not batch and _n_auth <= 0:
            break
        pack_y_block(batch)
        PENDING = PENDING[len(batch):]
    PENDING_SINCE = None
    return len(Y_BLOCKS)


def _sealer_loop():
    while BLOCK_INTERVAL > 0:
        time.sleep(min(1.0, max(0.2, BLOCK_INTERVAL / 3)))
        try:
            with _LOCK:
                nb = len(Y_BLOCKS)
                _flush_pending_locked()
                if len(Y_BLOCKS) != nb:
                    save_state()
        except Exception as e:
            print(f"[{Y['id']}] periodic sealing failed: {e}", flush=True)




def _verify_y_sig(blk: dict):
    ytee = dict(blk.get("y_tee") or {})
    sig_hex = str(ytee.get("sig") or "")
    if not sig_hex:
        return False
    core = {k: blk[k] for k in ("chain_id", "height", "prev", "root_y", "ts")}
    if not verify(Y_PUB, y_block_digest(core), bytes.fromhex(sig_hex)):
        raise ValueError(
            f"[{Y['id']}] the header signature of y block h{int(blk['height'])} does not verify"
            f" (pubkey {Y_PUB.hex()[:16]}...):\n"
            "  -> this history was not signed by the current y private key (key or mode was changed).\n"
            "  -> start with the key that produced the data, or wipe data and rerun.")
    return True


def _check_entry_tee(hdr: dict, tee: dict, y_h: int):
    if not tee or not tee.get("multisig"):
        return
    if os.environ.get("DEMO_SKIP_TEE_LOADCHECK"):
        return
    try:
        msg = mark_digest(hdr["chain_id"], hdr["height"], hdr["prev"],
                          hdr["txroot"], hdr["ts"], hdr["mark"])
        import bls_multisig as _MS
        ok = _MS.verify_registered(TEE_PUBKEYS,
                                   tee.get("signers"), msg,
                                   bytes.fromhex(tee["multisig"]),
                                   int((CFG.get("tee") or {}).get("t") or 3))
    except Exception as e:
        raise ValueError(f"[{Y['id']}] cannot parse the multisig of y block h{y_h}: {e}")
    if not ok:
        raise ValueError(
            f"[{Y['id']}] {hdr['chain_id']} h{hdr['height']} inside y block h{y_h} "
            f"has a multisig that does not verify (registry {sorted(TEE_PUBKEYS)}...):\n"
            "  -> this history was not signed by the current TEE mode (sim and http/keygen keys come from different sources).\n"
            "  -> start with the mode that produced the data (DEMO_TEE_BACKEND=sim|http), or wipe data and rerun;\n"
            "  -> for integration testing set DEMO_SKIP_TEE_LOADCHECK=1 to skip this check.")


def load_from_disk():
    global TREE_Y_TREE, TREE_Y_ROOT, _ROOTS_SYNCED, _ROOTS_DIGEST
    prev_hash = ZERO_HEX
    prev_height = {}
    prev_xhh = {}
    _tee_todo = []
    for h in STORE.list_heights():
        if h != len(Y_BLOCKS):
            raise ValueError(
                f"[{Y['id']}] block heights are not contiguous: expected {len(Y_BLOCKS)}, found {h} on disk, loading stopped")
        obj = STORE.load_header(h) or {}
        if "hash" not in obj:
            raise ValueError(f"[{Y['id']}] h{h} block header has no hash, loading stopped")
        check_schema(obj, f"y block header h{h}")
        entries = []
        for j, b in enumerate(STORE.list_entries(h)):
            hdr = b["header"]
            ch2, ht2 = hdr["chain_id"], hdr["height"]
            srec = proof_store.get(h, j)
            tee = srec.get("tee") if srec else None
            _tee_todo.append((hdr, tee, h, ch2, ht2))
            _xhh = block_header_hash_hex(
                {k: hdr[k] for k in ("chain_id", "height", "prev", "txroot", "ts")})
            for _nn in (b.get("auth_nonces") or []):
                if _nn:
                    SPENT_NONCES.add(str(_nn))
            for _lf in (b.get("auth_hashes") or []):
                if _lf:
                    SPENT_AUTHS.add(str(_lf).lower())
            try:
                _proof = (srec or {}).get("proof")
                if _proof is not None and not isinstance(_proof, dict):
                    raise ValueError(
                        f"[{Y['id']}] h{h} has an invalid proof field type"
                        f" ({type(_proof).__name__}), loading stopped")
                _pub_ins = (_proof or {}).get("public_inputs") or {}
                if not isinstance(_pub_ins, dict):
                    raise ValueError(
                        f"[{Y['id']}] h{h} has an invalid public_inputs type"
                        f" ({type(_pub_ins).__name__}), loading stopped")
                if _pub_ins:
                    for _nn in (_pub_ins.get("auth_nonces") or []):
                        if _nn:
                            SPENT_NONCES.add(str(_nn))
                    _cur = _REBUILT_ROOTS.get(ch2)
                    if _cur is None or ht2 > _cur[0]:
                        _REBUILT_ROOTS[ch2] = (
                            ht2,
                            _pub_ins.get("utxo_root"), _pub_ins.get("xout_root"),
                            _pub_ins.get("xin_root"), _pub_ins.get("balance"),
                            _pub_ins.get("next_idx"))
            except ValueError:
                raise
            except Exception as _e:
                print(f"[{Y['id']}] ⚠ h{h} ({ch2} h{ht2}) proof bundle failed to parse, "
                      f"skipping its cumulative root/nonce rebuild: {type(_e).__name__}: {_e}",
                      flush=True)
            entries.append({"chain_id": ch2, "height": ht2, "header": hdr,
                            "x_header_hash": _xhh,
                            "tee": tee,
                            "chain_url": b.get("chain_url")
                            or hdr.get("chain_url", "")})
            j += 1
        _auth_files = auth_files_for(h)
        _auths = []
        for _a in _auth_files:
            _p = {k: _a[k] for k in ("op", "chain_id", "amount",
                                     "expiry_height", "nonce")}
            _leaf = str(_a.get("leaf") or fq_to_hex(auth_hash_of({"payload": _p}))).lower()
            _auths.append({"leaf": _leaf, "index": int(_a["index"]), "payload": _p})
            AUTHS[_leaf] = {"y_height": h, "index": int(_a["index"]), "payload": _p}
        if not entries and not _auths:
            raise ValueError(f"[{Y['id']}] h{h} has no inclusion entries (b file missing), loading stopped")
        leaves = [y_included_leaf(e["header"]).hex() for e in entries]
        calc_root = included_root_hex([e["header"] for e in entries], _auths)
        if calc_root != obj.get("root_y"):
            raise ValueError(
                f"[{Y['id']}] h{h} inclusion root does not match header root_y: recomputed {calc_root[:16]}... "
                f"!= {str(obj.get('root_y'))[:16]}..., loading stopped")
        blk = dict(obj)
        blk["entries"] = entries
        blk["leaves"] = leaves
        blk["auths"] = _auths
        blk["n_auths"] = len(_auths)
        blk["n_included"] = len(entries)
        blk["included_root"] = calc_root
        core = {k: blk[k] for k in ("chain_id", "height", "prev", "root_y", "ts")}
        if y_block_header_hash_hex(core) != blk["hash"]:
            raise ValueError(f"[{Y['id']}] h{h} block header hash is not self-consistent, loading stopped")
        if blk.get("prev") != prev_hash:
            raise ValueError(
                f"[{Y['id']}] h{h} prev link is wrong: {str(blk.get('prev'))[:16]}... "
                f"!= previous block {prev_hash[:16]}..., loading stopped")
        Y_BLOCKS.append(blk)
        prev_hash = blk["hash"]
        for j, e in enumerate(entries):
            hdr = e["header"]
            ch, ht = hdr["chain_id"], hdr["height"]
            if ch in prev_height and ht != prev_height[ch] + 1:
                raise ValueError(
                    f"[{Y['id']}] h{h} source chain {ch} heights are not contiguous: "
                    f"{ht} != {prev_height[ch]} + 1, loading stopped")
            prev_height[ch] = ht
            _pv = str(hdr.get("prev") or "").lower()
            _expect_pv = prev_xhh.get(ch, ZERO_HEX)
            if _pv != _expect_pv:
                raise ValueError(
                    f"[{Y['id']}] h{h} source chain {ch} h{ht} has a wrong prev link: "
                    f"{_pv[:16]}... != previous entry {_expect_pv[:16]}..., loading stopped")
            prev_xhh[ch] = str(e.get("x_header_hash") or "").lower()
            _src_put(ch, ht, {"header": hdr,
                              "x_header_hash": e.get("x_header_hash"),
                              "tee": e.get("tee"),
                              "chain_url": e.get("chain_url", ""),
                              "y_height": h, "entry_index": j})
            if ch not in CHAINS:
                CHAINS[ch] = {"url": e.get("chain_url", ""), "last_height": ht}
            else:
                if e.get("chain_url"):
                    CHAINS[ch]["url"] = e["chain_url"]
                CHAINS[ch]["last_height"] = max(
                    CHAINS[ch].get("last_height", -1), ht)
    _all_tee = os.environ.get("Y_VERIFY_TEE_ALL", "") in ("1", "true", "True", "yes")
    if Y_BLOCKS:
        if _all_tee:
            for _b in Y_BLOCKS:
                _verify_y_sig(_b)
            for _it in _tee_todo:
                _check_entry_tee(_it[0], _it[1], _it[2])
            print(f"[{Y['id']}] audit mode: verifying {len(Y_BLOCKS)} y signatures block by block,"
                  f"and {len(_tee_todo)} entry multisigs one by one", flush=True)
        else:
            _tip = None
            for _b in reversed(Y_BLOCKS):
                _yy = _b.get("y_tee") or {}
                if _yy.get("sig"):
                    _tip = _b
                    break
            if _tip is None:
                print(f"[{Y['id']}] warning: no historical y block has y_tee, so startup cannot anchor the y chain by signature"
                      f" (old data; newly sealed blocks will carry signatures)", flush=True)
            else:
                _verify_y_sig(_tip)
                print(f"[{Y['id']}] startup anchor: verifying the header signature of y block h{int(_tip['height'])}"
                      f" (root_y already binds {len(_tip.get('entries') or [])} x entries of that block,"
                      f"the other {len(Y_BLOCKS) - 1} blocks are anchored by the prev chain)", flush=True)

    _fast = False
    if Y_BLOCKS and _tree_y_fast_enabled():
        _root = _tree_y_rebuild()
        _got = _tree_y_roots_read(len(Y_BLOCKS))
        if _got is not None and fq_to_hex(_root) == _got[0][-1]:
            TREE_Y_ROOTS[:] = _got[0]
            TREE_Y_ROOT_INDEX.clear()
            for _h, _r in enumerate(_got[0]):
                TREE_Y_ROOT_INDEX[_r] = _h
            _ROOTS_SYNCED = True
            _ROOTS_DIGEST = _got[1]
            _fast = True
            print(f"[{Y['id']}] tree_y: one-shot tree build + root table restore"
                  f" ({len(_got[0])} heights, no per-block replay)", flush=True)
    if not _fast:
        if Y_BLOCKS:
            _tree_y_roots_rebuild_all()
            print(f"[{Y['id']}] tree_y: rebuilding the root table block by block from y headers"
                  f" ({len(Y_BLOCKS)} heights, disk tree_y_roots.jsonl not trusted)",
                  flush=True)
        _tree_y_verify_full()
    _orph = STORE.cleanup_orphan_data(STORE.list_heights())
    if _orph:
        print(f"[{Y['id']}] cleaned up {_orph} orphan ledger entry files"
              f" (no matching y header; usually from a crash mid-seal last time)", flush=True)
    if Y_BLOCKS:
        print(f"[{Y['id']}] locally recovered {len(Y_BLOCKS)} y blocks / "
              f"{len(SRC)} source headers / tree_y root {tree_y_root_hex()[:16]}..."
              f"({STORE.header_dir} + {STORE.data_dir})")


def save_state():
    _st = {
        "chains": CHAINS,
        "utxo_root": UTXO_ROOT,
        "xout_root": XOUT_ROOT,
        "xin_root": XIN_ROOT,
        "auth_root": AUTH_ROOT,
        "balance": BALANCE,
        "tee_sc": {c: [int(v[0]), str(v[1])] for c, v in TEE_SC.items()},
        "next_idx": NEXT_IDX,
        "pending": PENDING,
        "spent_nonces": sorted(SPENT_NONCES),
        "spent_auths": sorted(SPENT_AUTHS),
    }
    _st["state_digest"] = y_state_digest(_st)
    _tip = Y_BLOCKS[-1]["hash"] if Y_BLOCKS else ZERO_HEX
    _st["state_tip_hash"] = _tip
    _st["state_binding"] = y_state_binding(_st, _tip)
    STORE.save_state(_st)


def load_state():
    st = STORE.load_state() or {}
    check_schema(st, "y state.json")
    return st


def verify_state(st: dict) -> bool:
    if not st:
        print("[y] state.json missing or empty => snapshot untrusted (rebuilding from disk)", flush=True)
        return False
    _want = st.get("state_digest")
    if not _want:
        print("[y] state.json has no content digest (old format) => snapshot untrusted", flush=True)
        return False
    _got = y_state_digest(st)
    if _got != _want:
        for _lv in (2, 1):
            if y_state_digest(st, legacy=_lv) == _want:
                globals()["_STATE_LEGACY"] = True
                print(f"[y] state.json uses the old digest format (lv{_lv}, content check passed)"
                      f"=> accepted and rewritten in the new format", flush=True)
                break
        else:
            print(f"[y] ⚠ state.json content digest mismatch (expected {_want[:16]}..., got "
                  f"{_got[:16]}...) => snapshot untrusted", flush=True)
            return False
    _tip = Y_BLOCKS[-1]["hash"] if Y_BLOCKS else ZERO_HEX
    if st.get("state_tip_hash") != _tip:
        print(f"[y] ⚠ state.json records a chain tip hash that does not match disk"
              f" (expected {str(st.get('state_tip_hash'))[:16]}..., got {_tip[:16]}...)"
              f"=> snapshot does not match the chain history", flush=True)
        return False
    _wb = st.get("state_binding")
    _gb = y_state_binding(st, _tip)
    if not _wb or _gb != _wb:
        print(f"[y] ⚠ state.json binding to the chain tip does not match (expected {str(_wb)[:16]}... "
              f"got {_gb[:16]}...) => state does not match the chain history", flush=True)
        return False
    return True


def apply_state(st: dict):
    for c, d in st.get("chains", {}).items():
        CHAINS[c] = dict(d)
    for c, r in st.get("utxo_root", {}).items():
        UTXO_ROOT[c] = r
    for c, r in st.get("xout_root", {}).items():
        XOUT_ROOT[c] = r
    for c, r in st.get("xin_root", {}).items():
        XIN_ROOT[c] = r
    for c, r in (st.get("auth_root") or {}).items():
        AUTH_ROOT[c] = r
    for c, r in (st.get("xout_root") or {}).items():
        AUTH_ROOT.setdefault(c, r)
    for c, r in st.get("balance", {}).items():
        BALANCE[c] = r
    for c, r in st.get("tee_sc", {}).items():
        try:
            TEE_SC[c] = (int(r[0]), str(r[1]).lower())
        except (TypeError, ValueError, IndexError):
            pass
    for c, r in st.get("next_idx", {}).items():
        NEXT_IDX[c] = r
    SPENT_NONCES.update(st.get("spent_nonces", []))
    SPENT_AUTHS.update(st.get("spent_auths", []))
    pass
    print(f"[y] restored the state snapshot: {len(CHAINS)} chains / tree_y root table {len(TREE_Y_ROOTS)}"
          f" / pending {len(st.get('pending') or [])}", flush=True)


def _restore_pending(st: dict):
    restored = 0
    for e in st.get("pending", []) or []:
        ch, ht = e.get("chain_id"), e.get("height")
        if ch is None or ht is None:
            continue
        if (ch, ht) in SRC:
            continue
        PENDING.append(e)
        SPENT_NONCES.update(str(n) for n in (e.get("auth_nonces") or []) if n)
        SPENT_AUTHS.update(str(x).lower()
                           for x in (e.get("auth_hashes") or []) if x)
        hdr = e.get("header") or {}
        try:
            xhh = block_header_hash_hex(
                {k: hdr[k] for k in ("chain_id", "height", "prev", "txroot", "ts")})
        except Exception:
            xhh = None
        _src_put(ch, ht, {"header": hdr, "x_header_hash": xhh,
                          "tee": e.get("tee"), "chain_url": e.get("chain_url", ""),
                          "y_height": None, "entry_index": None})
        CHAINS[ch] = {"url": e.get("chain_url", ""), "last_height": ht}
        restored += 1
    for (_kc, _kh), _kv in list(SRC.items()):
        _kt = (_kv or {}).get("tee") or {}
        _ksc = _kt.get("state_commit")
        if not _ksc:
            continue
        _cur = TEE_SC.get(_kc)
        if _cur is None or int(_kh) >= int(_cur[0]):
            TEE_SC[_kc] = (int(_kh), str(_ksc).lower())
    if PENDING:
        globals()["PENDING_SINCE"] = time.time()
    if restored:
        print(f"[{Y['id']}] restored {restored} accepted-but-unsealed records (they will be re-sealed)",
              flush=True)


def _check_state_vs_disk(st: dict, disk: dict) -> None:
    for ch, d in (st.get("chains") or {}).items():
        disk_h = int(disk.get(ch, -1))
        try:
            said = int(d.get("last_height", -1))
        except (TypeError, ValueError):
            continue
        if said > disk_h:
            raise ValueError(
                f"[{Y['id']}] state.json says {ch} reached h{said}, "
                f"but the on-disk history only reaches h{disk_h}: inconsistent data (were header/ or data/ deleted?).\n"
                "  -> restore a backup, or wipe that node's data dir and rerun.")
        if said < disk_h:
            print(f"[{Y['id']}] note: state.json says {ch} h{said}, behind disk h{disk_h};"
                  f"trusting disk (state will be written back)", flush=True)


_STATE = load_state()
_STATE_LEGACY = False
load_from_disk()
_DISK_CHAINS = {c: int((d or {}).get("last_height", -1)) for c, d in CHAINS.items()}
if _STATE:
    _check_state_vs_disk(_STATE, _DISK_CHAINS)
def _apply_rebuilt_roots():
    _kept, _applied = [], []
    for _c, _v in _REBUILT_ROOTS.items():
        _h, _ur, _xr, _ir, _bal, _ni = _v
        try:
            _snap_h = int((CHAINS.get(_c) or {}).get("last_height", -1))
        except (TypeError, ValueError):
            _snap_h = -1
        if _snap_h > int(_h):
            _kept.append(f"{_c}(snapshot h{_snap_h} > disk h{_h})")
            continue
        if _ur:
            UTXO_ROOT[_c] = _ur
        if _xr:
            XOUT_ROOT[_c] = _xr
            AUTH_ROOT[_c] = _xr
        if _ir:
            XIN_ROOT[_c] = _ir
        if _bal:
            BALANCE[_c] = _bal
        if _ni:
            NEXT_IDX[_c] = _ni
        _applied.append(f"{_c}@h{_h}")
    if _applied:
        print(f"[y] cumulative end state taken from on-disk proofs ({len(_applied)} source chains): "
              + ", ".join(_applied), flush=True)
    if _kept:
        print(f"[y] keeping the cumulative end state from the snapshot (disk proofs are older and include unsealed entries): "
              + ", ".join(_kept), flush=True)

    if _MODE != "tee":
        _gap = []
        for _c, _d in (CHAINS or {}).items():
            try:
                _tip = int((_d or {}).get("last_height", -1))
            except (TypeError, ValueError):
                _tip = -1
            _got = int((_REBUILT_ROOTS.get(_c) or (-1,))[0])
            if _tip > _got:
                _gap.append(f"{_c}: chain tip h{_tip}, rebuildable only to h{_got}")
        if _gap:
            raise ValueError(
                f"[{Y['id']}] the cumulative anchor cannot catch up with the chain tip; mode {_MODE} cannot continue:\n  - "
                + "\n  - ".join(_gap)
                + "\n  -> cause: that chain's history contains blocks from the tee mode (no proof, so the cumulative state cannot be rebuilt), "
                  "or the persisted proofs were deleted.\n"
                  "  -> action: bash run.sh reset to wipe the data and start over -- the chain never rolls back, so the cumulative state cannot be recovered;"
                  "the two modes never share data (run.sh checks the mode marker first).")


def _restore_pending_from_tmp():
    for _c, _h, _e in STORE.list_tmp_entries():
        _hdr = _e.get("header") or {}
        if not _hdr:
            continue
        if (_c, _h) in SRC:
            continue
        _cu = _e.get("chain_url") or _hdr.get("chain_url", "")
        _nx = [str(n) for n in (_e.get("auth_nonces") or []) if n]
        _nl = [str(x).lower() for x in (_e.get("auth_hashes") or []) if x]
        PENDING.append({"chain_id": _c, "height": _h, "header": _hdr,
                        "tee": _e.get("tee"), "chain_url": _cu,
                        "auth_nonces": _nx, "auth_hashes": _nl})
        SPENT_NONCES.update(_nx)
        SPENT_AUTHS.update(_nl)
        _src_put(_c, _h, {"header": _hdr,
                          "x_header_hash": block_header_hash_hex(
                              {k: _hdr[k] for k in ("chain_id", "height", "prev", "txroot", "ts")})
                          if all(k in _hdr for k in ("chain_id", "height", "prev", "txroot", "ts"))
                          else None,
                          "tee": _e.get("tee"),
                          "chain_url": _cu,
                          "y_height": None, "entry_index": None})
        if _c not in CHAINS:
            CHAINS[_c] = {"url": _cu, "last_height": _h}
        else:
            if _cu:
                CHAINS[_c]["url"] = _cu
            CHAINS[_c]["last_height"] = max(CHAINS[_c].get("last_height", -1), _h)
    if PENDING:
        globals()["PENDING_SINCE"] = time.time()
        print(f"[y] restored {len(PENDING)} accepted-but-unsealed records from the tmp/ staging area", flush=True)

    if PENDING:
        PENDING.sort(key=lambda e: (str(e.get("chain_id")), int(e.get("height", -1))))


if verify_state(_STATE):
    apply_state(_STATE)
    _apply_rebuilt_roots()
    _restore_pending_from_tmp()
    if _STATE_LEGACY:
        try:
            if Y_BLOCKS:
                _tree_y_roots_rebuild_all()
            save_state()
            print("[y] rewrote state.json with the new digest formula"
                  f" (tree_y root table rebuilt with {len(TREE_Y_ROOTS)} rows)", flush=True)
        except Exception as _e:
            print(f"[y] ⚠ failed to rewrite state.json (this run is unaffected): {_e}", flush=True)
else:
    print("[y] state.json untrusted => dropping it entirely (the cross-chain cumulative state is rebuilt from on-disk proofs)",
          flush=True)
    _STATE = {}
    _apply_rebuilt_roots()
    if Y_BLOCKS:
        print("[y] rebuilding the root table block by block from y headers (disk tree_y_roots.jsonl not trusted)",
              flush=True)
        _tree_y_roots_rebuild_all()
    _restore_pending_from_tmp()


def _backfill_src_urls():
    n = 0
    for (ch, _ht), v in SRC.items():
        if v.get("chain_url"):
            continue
        u = (CHAINS.get(ch) or {}).get("url", "")
        if u:
            v["chain_url"] = u
            n += 1
    if n:
        print(f"[y] backfilled chain_url for {n} source-chain entries (from registered chain URLs)", flush=True)
    return n


_restore_pending(_STATE)
_backfill_src_urls()


def y_healthz():
    return {"ok": True, "y_blocks": len(Y_BLOCKS), "pending": len(PENDING),
            "tree_y": tree_y_root_hex(), "chains": len(CHAINS),
            "headers": len(SRC), "last_sealed": (Y_BLOCKS[-1]["height"] if Y_BLOCKS else -1)}


def y_state():
    with _LOCK:
        _chains = {k: dict(v) if isinstance(v, dict) else v
                   for k, v in CHAINS.items()}
        _headers = [{"chain_id": k[0], "height": k[1], **v["header"],
                     "chain_url": v["chain_url"]}
                    for k, v in sorted(SRC.items())]
        _blocks = [{k: v for k, v in b.items() if k != "entries"}
                   | {"n_pending": len(PENDING)} for b in Y_BLOCKS]
        _tree = tree_y_root_hex()
        _np = len(PENDING)
    return {
        "pubkey": Y_PUB.hex(),
        "chains": _chains,
        "headers": _headers,
        "y_blocks": _blocks,
        "tree_y": _tree,
        "pending": _np,
        "storage": STORE.stats(),
    }


def _verify_tee_attest(tee: dict, chain_id: str, height: int,
                       header: dict, ident: str):
    if not CFG.get("tee"):
        return None
    if not tee or not tee.get("multisig"):
        return {"accepted": False, "reason": "missing multisig (TEE)"}
    _bh = mark_digest(chain_id, height, header["prev"], header["txroot"],
                      header["ts"], ident)
    import bls_multisig as _MS
    if not _MS.verify_registered(TEE_PUBKEYS, tee.get("signers"), _bh,
                                 bytes.fromhex(tee["multisig"]),
                                 int(CFG["tee"].get("t") or 3)):
        return {"accepted": False,
                "reason": "multisig not accepted (member/pubkey/quorum mismatch)"}
    import state_commit as _SC
    _ok_sc, _why_sc = _SC.check_chain(TEE_SC.get(chain_id), chain_id, height,
                                      header["prev"], header["txroot"],
                                      header["ts"], tee)
    if not _ok_sc:
        return {"accepted": False, "reason": _why_sc}
    return None


def _verify_zk_attest(proof: dict, header: dict, chain_id: str, height: int,
                      auths: list, _mint: int, _burn: int):
    _pub_ins = (proof or {}).get("public_inputs") or {}
    _pi_hy = str(_pub_ins.get("hash_y") or "").lower()
    _has_cci = bool(_pi_hy) and _pi_hy.strip("0") != ""

    try:
        _pi_mint = slot_hex(_pub_ins.get("auth_mint_sum") or "")
        _pi_burn = slot_hex(_pub_ins.get("auth_burn_sum") or "")
    except (TypeError, ValueError):
        _pi_mint = _pi_burn = -1
    for _k, _v in (("auth_mint_total", _pi_mint), ("auth_burn_total", _pi_burn)):
        if _k in _pub_ins:
            try:
                if int(_pub_ins[_k]) != _v:
                    return {"accepted": False,
                            "reason": f"{_k} does not match the net amount committed by the SNARK"}
            except (TypeError, ValueError):
                return {"accepted": False, "reason": f"{_k} has an invalid format"}
    if _pi_mint != _mint or _pi_burn != _burn:
        return {"accepted": False,
                "reason": f"mint/burn counts do not match the authorization: proof(mint={_pi_mint},burn={_pi_burn}) "
                          f"vs auth(mint={_mint},burn={_burn})"}

    _want_acc = fq_to_hex(zkp.auth_acc_of(auths)).lower()
    _got_acc = str(_pub_ins.get("auth_acc") or "").lower()
    if not _got_acc:
        return {"accepted": False,
                "reason": "the proof has no auth_acc (cannot verify the auth-set binding)"}
    if _got_acc != _want_acc:
        return {"accepted": False,
                "reason": (f"auth set mismatch: proof auth_acc={_got_acc[:12]}... "
                           f"!= {_want_acc[:12]}... folded from {len(auths)} authorizations"
                           f" (x under-reported, over-reported or reordered the authorizations)")}


    if slot_hex(_pub_ins.get("tree_y") or "") != 0:
        _hash_y = _pub_ins.get("hash_y")
        _height_y = _pub_ins.get("height_y")
        if not _hash_y or not _height_y:
            return {"accepted": False,
                    "reason": "a CCI block is missing hash_y/height_y (the highest y header this block references)"}
        _hh = {b["hash"]: int(b["height"]) for b in Y_BLOCKS if b.get("hash")}
        if _hash_y not in _hh:
            return {"accepted": False,
                    "reason": f"hash_y is not a y header hash that y ever produced ({_hash_y[:12]}...)"}
        if _hh[_hash_y] != slot_hex(_height_y):
            return {"accepted": False,
                    "reason": (f"height_y does not match the y header height: height_y={slot_hex(_height_y)} "
                               f"!= actual y height {_hh[_hash_y]}")}
        _ty_hex = str(_pub_ins.get("tree_y") or "").lower()
        _ty_h = tree_y_root_height(_ty_hex)
        if _ty_h < 0:
            return {"accepted": False,
                    "reason": (f"tree_y is not a root that y ever produced ({_ty_hex[:12]}...)"
                               f"-- the proof may be tampered with or come from another chain")}
        if slot_hex(_height_y) > _ty_h:
            return {"accepted": False,
                    "reason": (f"tree_y is anchored at y h{_ty_h}, but the referenced y block is at "
                               f"h{slot_hex(_height_y)} (later than the anchor, so it cannot be in that subtree)")}
        _cur_h = len(TREE_Y_ROOTS) - 1
        if _ty_h != _cur_h:
            print(f"[{Y['id']}] accepting historical tree_y root h{_ty_h} (current h{_cur_h}): "
                  f"append-only => the current tree contains it", flush=True)
    elif _has_cci:
        return {"accepted": False,
                "reason": "a CCI block has tree_y = 0 (contradicts pub_ins.hash_y, likely tampered with)"}


    _want_be = str(getattr(zkp, "BACKEND", "") or "").lower()
    _got_be = str((proof or {}).get("backend") or "").lower()
    if _got_be != _want_be:
        return {"accepted": False,
                "reason": f"proving backend mismatch: y expects {_want_be}, got {_got_be or '(undeclared)'}"}
    if _want_be == "binius64":
        _sn = (proof or {}).get("snark")
        if not isinstance(_sn, dict) or not _sn.get("z0_hex"):
            return {"accepted": False,
                    "reason": "a real proof is missing snark.z0_hex (cannot verify cross-block continuity)"}
    try:
        _vok = zkp.verify(proof, header)
    except Exception as _e:
        return {"accepted": False, "retryable": True,
                "reason": f"the y-side verifier backend is temporarily unavailable (retryable): "
                          f"{type(_e).__name__}: {str(_e)[:160]}"}
    if not _vok:
        return {"accepted": False, "reason": "zero-knowledge proof invalid"}




    if "utxo_root" not in _pub_ins:
        return {"accepted": False, "reason": "the proof has no utxo_root (the in-chain UTXO commitment)"}
    for _k in ("balance", "next_idx"):
        if _k not in _pub_ins:
            return {"accepted": False, "reason": f"the proof has no {_k} (cross-block cumulative state)"}
    snark = proof.get("snark")
    prev_utxo = UTXO_ROOT.get(chain_id, EMPTY_UTXO_ROOT)
    _z0 = _proof_z0(proof)
    if _z0 is None:
        return {"accepted": False,
                "reason": "the proof has no z0 (cannot verify utxo/xout/xin/balance/next_idx continuity)"}
    if _z0 is not None:
        _i_tc = SXA.STATE_NAMES.index("tx_count")
        if str(_z0[_i_tc]).lower() != ZERO_HEX:
            return {"accepted": False,
                    "reason": (f"tx_count initial value is not 0: z0[{_i_tc}]={str(_z0[_i_tc])[:12]}... "
                               "(a block's tx slots must be numbered from 0)")}
        _i_aa = SXA.STATE_NAMES.index("auth_acc")
        if str(_z0[_i_aa]).lower() != ZERO_HEX:
            return {"accepted": False,
                    "reason": (f"auth_acc initial value is not 0: z0[{_i_aa}]={str(_z0[_i_aa])[:12]}... "
                               "(the authorization hash chain must start at 0)")}
        _i_ms = SXA.STATE_NAMES.index("auth_mint_sum")
        if str(_z0[_i_ms]).lower() != ZERO_HEX:
            _ms_v = slot_hex(str(_z0[_i_ms]))
            return {"accepted": False,
                    "reason": (f"auth_mint_sum initial value is not 0: z0[{_i_ms}]={_ms_v} "
                               "(the net-issuance accumulator must start at 0)")}
        _i_bs = SXA.STATE_NAMES.index("auth_burn_sum")
        if str(_z0[_i_bs]).lower() != ZERO_HEX:
            _bs_v = slot_hex(str(_z0[_i_bs]))
            return {"accepted": False,
                    "reason": (f"auth_burn_sum initial value is not 0: z0[{_i_bs}]={_bs_v} "
                               "(the net-issuance accumulator must start at 0)")}
        z0_utxo = _z0[2]
        if z0_utxo != prev_utxo:
            return {"accepted": False,
                    "reason": f"in-chain UTXO root is not continuous: z0={z0_utxo[:12]}... != previous end state {prev_utxo[:12]}..."}
        prev_xout = XOUT_ROOT.get(chain_id, EMPTY_XOUT_ROOT)
        prev_xin = XIN_ROOT.get(chain_id, EMPTY_XIN_ROOT)
        prev_auth = AUTH_ROOT.get(chain_id) or prev_xout
        z0_xout = _z0[0]
        z0_xin = _z0[1]
        z0_auth = _z0[SXA.STATE_NAMES.index("auth_root")]
        if z0_xout != prev_xout:
            return {"accepted": False,
                    "reason": f"cross-chain output key root is not continuous: z0={z0_xout[:12]}... "
                              f"!= previous end state {prev_xout[:12]}..."}
        if z0_xin != prev_xin:
            return {"accepted": False,
                    "reason": f"cross-chain input key root is not continuous: z0={z0_xin[:12]}... "
                              f"!= previous end state {prev_xin[:12]}..."}
        if z0_auth != prev_auth:
            return {"accepted": False,
                    "reason": f"authorization key root is not continuous: z0={z0_auth[:12]}... "
                              f"!= previous end state {prev_auth[:12]}..."}
        if not (z0_xout == z0_xin == z0_auth):
            return {"accepted": False,
                    "reason": ("the uniqueness tree's three slots have different roots: xout/xin/auth = "
                               f"{z0_xout[:8]}…/{z0_xin[:8]}…/{z0_auth[:8]}…"
                               "(this model requires one merged tree)")}
        z0_chain = _z0[SXA.STATE_NAMES.index("chain_id")]
        if z0_chain != fq_to_hex(chain_elem(chain_id)):
            return {"accepted": False,
                    "reason": "the proof's public chain input does not match the header chain"}
        _i_bh = SXA.STATE_NAMES.index("block_hash")
        _i_pn = SXA.STATE_NAMES.index("prev_height")
        _z0_bh = str(_z0[_i_bh]).lower()
        try:
            _z0_pn = slot_hex(str(_z0[_i_pn]))
        except (TypeError, ValueError):
            return {"accepted": False, "reason": "invalid z0.prev_height"}
        if _z0_bh != str(header["prev"]).lower():
            return {"accepted": False,
                    "reason": (f"the proof's block_hash does not match this block's prev: z0.block_hash="
                               f"{_z0_bh[:12]}... != header {str(header['prev'])[:12]}...")}
        if int(height) == 0:
            if _z0_bh != ZERO_HEX:
                return {"accepted": False,
                        "reason": "the genesis block's z0.block_hash must be all zeros"}
            if _z0_pn != 0:
                return {"accepted": False,
                        "reason": f"the genesis block's z0.prev_height must be 0 (got {_z0_pn})"}
        else:
            if _z0_pn != int(height) - 1:
                return {"accepted": False,
                        "reason": (f"z0.prev_height={_z0_pn} != height-1="
                                   f"{int(height) - 1} (height not contiguous)")}
            _prev_ent = SRC.get((chain_id, int(height) - 1)) or {}
            _prev_hh = str(_prev_ent.get("x_header_hash") or "").lower()
            if not _prev_hh:
                return {"accepted": False,
                        "reason": (f"no x header hash for h{int(height) - 1} to compare against"
                                   "(the header-chain anchor cannot be verified)")}
            if _prev_hh != _z0_bh:
                return {"accepted": False,
                        "reason": ("header-chain anchor broken: z0.block_hash does not equal the previous x header hash"
                                   f"({_z0_bh[:12]}... != {_prev_hh[:12]}...)")}
        _i_pt = SXA.STATE_NAMES.index("prev_ts")
        try:
            _z0_pt = slot_hex(str(_z0[_i_pt]))
        except (TypeError, ValueError, IndexError):
            return {"accepted": False, "reason": "invalid z0.prev_ts"}
        if int(height) == 0:
            if _z0_pt != 0:
                return {"accepted": False,
                        "reason": f"the genesis block's z0.prev_ts must be 0 (got {_z0_pt})"}
        else:
            _pt_ent = SRC.get((chain_id, int(height) - 1)) or {}
            _pt_prev = int((_pt_ent.get("header") or {}).get("ts", -1))
            if _pt_prev < 0:
                return {"accepted": False,
                        "reason": f"no x header ts for h{int(height) - 1} to compare against"}
            if _z0_pt != _pt_prev:
                return {"accepted": False,
                        "reason": (f"ts rolling anchor broken: z0.prev_ts={_z0_pt} != "
                                   f"previous block ts={_pt_prev}")}
        prev_bal = BALANCE.get(chain_id)
        if prev_bal is None:
            prev_bal = (CFG.get("genesis_bal_commit")
                        or Y.get("genesis_bal_commit") or {}).get(chain_id)
            if prev_bal is None and chain_id not in BALANCE:
                print(f"[y] ⚠ {chain_id} has no genesis_bal_commit: skipping the first-block balance anchor check",
                      flush=True)
        z0_bal = _z0[SXA.STATE_NAMES.index("balance")]
        if prev_bal is not None and z0_bal != prev_bal:
            return {"accepted": False,
                    "reason": f"cumulative balance is not continuous: z0={z0_bal[:12]}... != previous end state {prev_bal[:12]}..."}
        prev_nidx = NEXT_IDX.get(chain_id, fq_to_hex(int(0)))
        z0_nidx = _z0[SXA.STATE_NAMES.index("next_idx")]
        if z0_nidx != prev_nidx:
            return {"accepted": False,
                    "reason": (f"UTXO slot counter is not continuous: z0={z0_nidx[:12]}... "
                               f"!= previous end state {prev_nidx[:12]}...")}

    return None


def submit_block(body: dict):
    header = body["header"]
    proof = body.get("proof") or {}
    chain_id, height = header["chain_id"], header["height"]

    _need = ("chain_id", "height", "prev", "txroot", "ts")
    _miss = [k for k in _need if k not in header]
    if _miss:
        return {"accepted": False, "reason": f"block header is missing fields: {_miss}"}
    core = {k: header[k] for k in _need}
    xhh = block_header_hash_hex(core)
    if (chain_id, height) in SRC:
        return {"accepted": False, "reason": "this block is already submitted",
                "code": "ALREADY_SUBMITTED", "retryable": False}

    if chain_id not in CHAINS:
        return {"accepted": False, "reason": "source chain not registered, submission rejected"}

    mark = header.get("mark")
    if _MODE == "tee":
        _tee_mark = (body.get("tee") or {}).get("mark")
        if _tee_mark is None or isinstance(_tee_mark, bool):
            return {"accepted": False,
                    "reason": "TEE mode is missing tee.mark (the marker recomputed by the enclave)"}
        ident = str(_tee_mark).strip().lower()
        _has_cci = len(ident) == HASH_HEX_LEN
        _want = f"tee.mark={ident[:12]}…"
    else:
        _pi_m = proof.get("public_inputs") or {}
        _pi_hy = str(_pi_m.get("hash_y") or "").lower()
        _has_cci = bool(_pi_hy) and _pi_hy.strip("0") != ""
        _pi_v = _pi_m.get("v")
        try:
            _pvi = slot_hex(_pi_v) if isinstance(_pi_v, str) else int(_pi_v)
        except (TypeError, ValueError):
            _pvi = None
        if _pvi is not None and _pvi not in (2, 3):
            return {"accepted": False,
                    "reason": f"invalid proof public input v: {_pvi} (must be 2/3)"}
        if _has_cci:
            ident = _pi_hy
            _want = f"hash_y={_pi_hy[:12]}…"
        else:
            if _pvi is None:
                return {"accepted": False,
                        "reason": "this block has no CCI and the proof lacks public input v => the marker cannot be determined"}
            ident = str(_pvi)
            _want = f"v={_pvi}"
    if mark is None or isinstance(mark, bool):
        _mkn = None
    elif isinstance(mark, int):
        _mkn = str(mark)
    else:
        _s = str(mark).strip().lower()
        _mkn = str(int(_s)) if (_s.isdigit() and len(_s) < HASH_HEX_LEN) else _s
    if _mkn != ident:
        return {"accepted": False,
                "reason": f"marker does not match the derived value: mark={str(mark)[:16]!r} != {_want}"}
    if _has_cci and not any(b.get("hash") == ident for b in Y_BLOCKS):
        return {"accepted": False,
                "reason": f"the y block hash referenced by mark does not exist ({ident[:12]}...)"}

    _need = ("chain_id", "height", "prev", "txroot", "ts")
    _miss = [k for k in _need if k not in header]
    if _miss:
        return {"accepted": False, "reason": f"block header is missing fields: {_miss}"}
    header = {k: header[k] for k in _need}
    header["mark"] = ident

    expect_h = chain_seq(chain_id) + 1
    if int(header["height"]) != expect_h:
        return {"accepted": False,
                "reason": f"block height is not contiguous: expected h{expect_h}, got h{header['height']}"}
    if height == 0:
        if header["prev"] != ZERO_HEX:
            return {"accepted": False, "reason": "invalid genesis prev"}
    else:
        prev = SRC.get((chain_id, height - 1))
        if not prev:
            return {"accepted": False, "reason": "missing the previous block header (forks are not accepted)"}
        if prev.get("x_header_hash") != header["prev"]:
            return {"accepted": False, "reason": "prev mismatch"}

    _now = int(time.time())
    try:
        _ts = int(header["ts"])
    except Exception:
        return {"accepted": False,
                "reason": f"invalid block header ts: {header.get('ts')!r}"}
    if abs(_ts - _now) > TS_MAX_SKEW:
        return {"accepted": False,
                "reason": f"block timestamp skew too large: ts={_ts}, y local={_now}"
                          f" (allowed ±{TS_MAX_SKEW}s)"}
    if height > 0:
        _pts = int((prev.get("header") or {}).get("ts", 0))
        if _ts <= _pts:
            return {"accepted": False,
                    "reason": f"block timestamp is not strictly increasing: ts={_ts} <= {_pts} of previous block h{height - 1} (the circuit/TEE requires ts > previous ts)"}

    auths = body.get("auths", [])
    _mint = _burn = 0
    _pub_ins = (proof or {}).get("public_inputs") or {}
    _seen_leaves = set()
    if auths:
        for a in auths:
            p = a.get("payload") or {}
            if p.get("chain_id") != chain_id:
                return {"accepted": False, "reason": "authorization chain id mismatch"}
            _leaf = fq_to_hex(auth_hash_of({"payload": p})).lower()
            _rec = AUTHS.get(_leaf)
            if not _rec:
                return {"accepted": False,
                        "reason": ("authorization not on the y chain: the ledger has no such leaf "
                                   f"{_leaf[:12]}... (x must wait for y to seal a block after issuance, "
                                   "and can only produce a block once /auth?hash= returns the SPV)")}
            for _k in ("op", "chain_id", "amount", "expiry_height", "nonce"):
                if str(_rec["payload"].get(_k)) != str(p.get(_k)):
                    return {"accepted": False,
                            "reason": f"authorization field does not match the y ledger: {_k}"}
            try:
                _exp = int(p.get("expiry_height", 0))
            except (TypeError, ValueError):
                return {"accepted": False,
                        "reason": "invalid authorization expiry_height (not an integer)"}
            if not (height < _exp):
                return {"accepted": False,
                        "reason": (f"authorization expired: block height {height} >= expiry_height "
                                   f"{_exp} (expired authorizations cannot enter a block)")}
            if _leaf in SPENT_AUTHS or _leaf in _seen_leaves:
                return {"accepted": False,
                        "reason": f"authorization already used (auth_hash replay): {_leaf[:16]}..."}
            _seen_leaves.add(_leaf)
        def _amt(a):
            try:
                return int(a["payload"].get("amount", 0))
            except (TypeError, ValueError):
                return -1
        _mint = sum(_amt(a) for a in auths
                    if a["payload"].get("op") == "mint")
        _burn = sum(_amt(a) for a in auths
                    if a["payload"].get("op") in ("burn", "redeem"))

    tee = body.get("tee")
    _att = None
    if _MODE in ("tee", "both"):
        _att = _verify_tee_attest(tee, chain_id, height, header, ident)
    if _att is None and _MODE in ("zk", "both"):
        _att = _verify_zk_attest(proof, header, chain_id, height, auths,
                                 _mint, _burn)
    if _att:
        return _att

    _tee = body.get("tee")


    _rec = {"chain_id": chain_id, "height": height, "tee": _tee}
    _rec["proof"] = proof
    _put = proof_store.put_provisional(chain_id, height, _rec)
    if not (_put or {}).get("ok"):
        return {"accepted": False,
                "reason": ("failed to store the proof (proof_store persist): "
                           f"{(_put or {}).get('msg', 'unknown error')}")}
    for _a in (auths or []):
        _n = (_a.get("payload") or {}).get("nonce")
        if _n is not None:
            SPENT_NONCES.add(_n)
    SPENT_AUTHS.update(_seen_leaves)
    _nonces = [str((_a.get("payload") or {}).get("nonce"))
               for _a in (auths or [])
               if (_a.get("payload") or {}).get("nonce") is not None]
    if _MODE in ("tee", "both") and isinstance(body.get("tee"), dict) \
            and body["tee"].get("state_commit"):
        TEE_SC[chain_id] = (int(height), str(body["tee"]["state_commit"]).lower())
    _leaves = sorted(_seen_leaves)
    entry = {"chain_id": chain_id, "height": height, "header": header,
             "tee": _tee, "chain_url": body.get("chain_url", ""),
             "auth_nonces": _nonces, "auth_hashes": _leaves}
    try:
        STORE.save_tmp_entry(chain_id, height,
                             {"header": header, "x_header_hash": xhh,
                              "chain_url": entry["chain_url"],
                              "auth_nonces": _nonces,
                              "auth_hashes": _leaves})
    except Exception as e:
        return {"accepted": False,
                "reason": f"staging write failed: {e}"}
    _src_put(chain_id, height, {"header": header, "x_header_hash": xhh,
                                "tee": _tee, "chain_url": entry["chain_url"]})
    CHAINS[chain_id] = {"url": entry["chain_url"], "last_height": height}
    if _pub_ins:
        UTXO_ROOT[chain_id] = _pub_ins["utxo_root"]
        if "xout_root" in _pub_ins:
            XOUT_ROOT[chain_id] = _pub_ins["xout_root"]
        if "xin_root" in _pub_ins:
            XIN_ROOT[chain_id] = _pub_ins["xin_root"]
        AUTH_ROOT[chain_id] = _pub_ins.get("auth_root") or _pub_ins["xout_root"]
        BALANCE[chain_id] = _pub_ins["balance"]
        NEXT_IDX[chain_id] = _pub_ins["next_idx"]
    with _LOCK:
        PENDING.append(entry)
        if PENDING_SINCE is None:
            globals()["PENDING_SINCE"] = time.time()
        nb = _flush_pending_locked()
        save_state()
    return {"accepted": True, "chain_id": chain_id, "height": height,
            "y_blocks": nb, "pending": len(PENDING)}


def _wait_seal_window(timeout: float | None = None) -> None:
    if BLOCK_INTERVAL <= 0:
        return
    end = time.time() + (timeout if timeout is not None else BLOCK_INTERVAL + 2.0)
    while time.time() < end:
        with _LOCK:
            if not PENDING and not AUTH_PENDING:
                return
            since = PENDING_SINCE
        if since is None:
            return
        left = BLOCK_INTERVAL - (time.time() - since)
        if left <= 0:
            return
        time.sleep(min(left, 0.2))


def seal(body: dict):
    _wait_seal_window()
    with _LOCK:
        nb = _flush_pending_locked(force=True)
        save_state()
    return {"sealed": len(Y_BLOCKS), "pending": len(PENDING)}


class RegisterConflict(Exception):

    code = "CHAIN_URL_CONFLICT"
    http_status = 409
    retryable = False


def register(b: dict):
    cid = b["chain_id"]
    url = b["url"]
    prev = CHAINS.get(cid) or {}
    _ph0 = prev.get("last_height", -1)
    _ph = -1 if _ph0 is None else int(_ph0)
    if (prev.get("url") and prev["url"] != url and _ph >= 0
            and not b.get("force")):
        raise RegisterConflict(
            f"{cid} already has {_ph + 1} blocks and is registered at {prev['url']}; refusing to rewrite it to {url}; "
            "to take over this chain, pass force:true (or run bash run.sh reset first)")
    CHAINS[cid] = {"url": url, "last_height": prev.get("last_height", -1)}
    save_state()
    return {"ok": True, "chain_id": cid, "url": url,
            "last_height": CHAINS[cid]["last_height"],
            "replaced": (prev["url"] if prev.get("url") and prev["url"] != url
                         else None)}


def _auth_token() -> str:
    return str(CFG["params"].get("auth_token")
               or os.environ.get("DEMO_AUTH_TOKEN") or "")


def _authorize_http(handler, body: dict):
    tok = _auth_token()
    if tok:
        got = handler.headers.get("X-Auth-Token") or ""
        if not secrets.compare_digest(str(got), tok):
            raise PermissionError("the authorization endpoint requires a correct X-Auth-Token (params.auth_token)")
    return authorize(body)


def _auth_slots_taken(chain_id: str) -> set:
    from model import auth_slot as _as
    out = set()
    for _rec in list(AUTHS.values()):
        _pl = _rec.get("payload") or {}
        if str(_pl.get("chain_id") or "") != chain_id:
            continue
        try:
            out.add(_as(int(auth_hash_of({"payload": _pl})), SXA.KDEPTH))
        except Exception:
            continue
    for _pl in list(AUTH_PENDING):
        if str((_pl or {}).get("chain_id") or "") != chain_id:
            continue
        try:
            out.add(_as(int(auth_hash_of({"payload": _pl})), SXA.KDEPTH))
        except Exception:
            continue
    return out


def authorize(b: dict):
    _chain = b.get("chain_id")
    if not isinstance(_chain, str) or not _chain:
        raise ValueError(f"authorization chain_id is missing or not a string: {_chain!r}")
    if _chain not in CHAINS and _chain not in (CFG.get("peers") or {}):
        raise ValueError(
            f"unknown authorization chain_id: {_chain!r} (registered: {sorted(CHAINS)};"
            f"configured peers {sorted(CFG.get('peers') or {})}) --"
            f"have that chain /register first, or check for a typo")
    _amt = b.get("amount")
    if isinstance(_amt, bool) or not isinstance(_amt, int):
        raise ValueError(f"authorization amount must be an integer: {_amt!r}")
    if _amt <= 0:
        raise ValueError(f"authorization amount must be a positive integer: {_amt}")
    if _amt >= (1 << 64):
        raise ValueError(f"authorization amount must be < 2^64: {_amt} (same bound as the circuit assert_range64)")
    _last_h = int((CHAINS.get(_chain) or {}).get("last_height", -1))
    try:
        _win = int(CFG["params"].get("auth_expiry_height", 86400))
    except (TypeError, ValueError):
        _win = 86400
    _cap = min(max(_win, 1), 1 << 32)
    exp = b.get("expiry_height")
    if exp is None:
        exp = _last_h + _cap
    if isinstance(exp, bool) or not isinstance(exp, int):
        try:
            exp = int(exp)
        except (TypeError, ValueError):
            raise ValueError(f"authorization expiry_height must be an integer: {b.get('expiry_height')!r}")
    _min_exp = max(1, _last_h + 2)
    if exp < _min_exp:
        raise ValueError(
            f"authorization expiry_height={exp} is too small: at least {_min_exp} required"
            f" (that chain is at h{_last_h}; x requires next block height < expiry_height)")
    if exp - _last_h > _cap:
        raise ValueError(
            f"authorization expiry_height={exp} too far: {exp} - current chain height {_last_h} = "
            f"{exp - _last_h} > window {_cap}"
            f" (requires expiry_height <= current block height + {_cap}; "
            f"expiry_height is a **block height**, not a timestamp)")
    _op = str(b.get("op", "mint")).lower()
    if _op not in ("mint", "burn", "redeem"):
        raise ValueError(
            f"invalid authorization op: {b.get('op')!r} (only mint / burn / redeem are allowed) --"
            f"the circuit auth_op only accepts 1/2; other values make any block using this authorization unprovable")
    _nonce = b.get("nonce")
    if _nonce is None:
        _nonce = os.urandom(16).hex()
    elif not isinstance(_nonce, str) or not (0 < len(_nonce) <= 64):
        raise ValueError(
            f"authorization nonce must be a string of 1..64 chars: {_nonce!r}")
    with _LOCK:
        payload = {"op": _op, "chain_id": _chain,
                   "amount": int(_amt),
                   "expiry_height": int(exp),
                   "nonce": _nonce}
        leaf = fq_to_hex(auth_hash_of({"payload": payload}))
        from model import auth_slot as _as
        _taken = _auth_slots_taken(_chain)
        if b.get("nonce") is not None:
            if _as(int(auth_hash_of({"payload": payload})), SXA.KDEPTH) in _taken:
                raise ValueError(
                    f"the auth slot for this nonce is already taken (collision): {_nonce[:16]}... -- "
                    f"with two authorizations in one slot the second can never be proven; use another nonce")
        else:
            for _try in range(64):
                if _as(int(auth_hash_of({"payload": payload})), SXA.KDEPTH) not in _taken:
                    break
                _nonce = os.urandom(16).hex()
                payload["nonce"] = _nonce
                leaf = fq_to_hex(auth_hash_of({"payload": payload}))
            else:
                raise ValueError(
                    f"auth slot collided 64 times in a row (chain {_chain}, its partition already holds "
                    f"{len(_taken)} slots) -- retry later or change the amount")
        for _p in AUTH_PENDING:
            if _p.get("nonce") != _nonce:
                continue
            if fq_to_hex(auth_hash_of({"payload": _p})) == leaf:
                return {"status": "pending", "leaf": leaf, "onchain": False,
                        "auth": {"payload": payload}, "y_height": None,
                        "idempotent": True}
            raise ValueError(
                f"this nonce is already used by another authorization: {_nonce[:16]}... (use another one)")
        if _nonce in SPENT_NONCES:
            raise ValueError(f"authorization nonce already used: {_nonce[:16]}... (use another one)")
        if leaf not in AUTHS and all(
                fq_to_hex(auth_hash_of({"payload": p})) != leaf
                for p in AUTH_PENDING):
            _cap = int(CFG["params"].get("auth_pending_max", 4096) or 4096)
            if len(AUTH_PENDING) >= _cap:
                raise ValueError(
                    f"pending authorizations are full ({len(AUTH_PENDING)}/{_cap}) --"
                    f"wait for y to seal and drain them, or raise params.auth_pending_max")
            AUTH_PENDING.append(payload)
            if PENDING_SINCE is None:
                globals()["PENDING_SINCE"] = time.time()
            if BLOCK_INTERVAL <= 0:
                _flush_pending_locked(force=True)
    return {"status": ("onchain" if leaf in AUTHS else "pending"),
            "leaf": leaf,
            "onchain": leaf in AUTHS,
            "auth": {"payload": payload},
            "y_height": (AUTHS.get(leaf) or {}).get("y_height")}


def parse_q(handler):
    return {k: v[0] for k, v in parse_qs(urlparse(handler.path).query).items()}


def _get_proof(self):
    q = parse_q(self)
    ch, ht = q["chain_id"], int(q["height"])
    it = SRC.get((ch, ht))
    if not it:
        return {"error": "not found"}
    yh, ji = it.get("y_height"), it.get("entry_index")
    rec = proof_store.get(yh, ji) if (yh is not None and ji is not None) else None
    if rec is None:
        rec = proof_store.get_provisional(ch, ht)
    return rec if rec else {"error": "proof not archived",
                            "x_header_hash": it.get("x_header_hash")}


def _get_header(self):
    q = parse_q(self)
    it = SRC.get((q["chain_id"], int(q["height"])))
    return (it["header"] | {"chain_url": it["chain_url"]}) if it else {"error": "not found"}


def _get_header_by_hash(self):
    q = parse_q(self)
    hh = q.get("hash", "").lower()
    for (ch, ht), v in SRC.items():
        if (v.get("x_header_hash") or "").lower() == hh:
            return {"exists": True, "chain_id": ch, "height": ht,
                    "prev": v["header"]["prev"], "txroot": v["header"]["txroot"],
                    "header": v["header"], "chain_url": v["chain_url"]}
    return {"exists": False, "hash": hh}


def y_headers_impl(h0: int, h1: int) -> dict:
    if h1 < h0:
        return {"error": "to < from"}
    if h1 - h0 + 1 > 4096:
        return {"error": f"at most 4096 blocks per call (requested {h1 - h0 + 1})"}
    top = len(Y_BLOCKS) - 1
    if h0 < 0 or h1 > top:
        return {"error": f"y height out of range: requested {h0}..{h1}, current top {top}"}
    out = []
    for h in range(h0, h1 + 1):
        b = Y_BLOCKS[h]
        out.append([int(h),
                    {k: b[k] for k in ("chain_id", "height", "prev",
                                       "root_y", "ts")},
                    str((b.get("y_tee") or {}).get("sig") or "")])
    return {"ok": True, "from": h0, "to": h1, "y_headers": out}


def _get_y_headers(self):
    q = parse_q(self)
    try:
        h0 = int(q.get("from", 0))
        h1 = int(q.get("to", h0))
    except (TypeError, ValueError):
        return {"error": "invalid from/to"}
    return y_headers_impl(h0, h1)


def _get_y_block(self):
    q = parse_q(self)
    hh = q.get("hash", "").lower()
    for b in Y_BLOCKS:
        if b["hash"].lower() == hh:
            return {"exists": True, "height": b["height"], "hash": b["hash"],
                    "n_included": b["n_included"],
                    "included_root": b["included_root"], "block": b}
    return {"exists": False, "hash": hh}


def spv_by_hash_impl(hh: str) -> dict:
    hh = (hh or "").lower()
    loc = None
    for (ch, ht), v in SRC.items():
        if (v.get("x_header_hash") or "").lower() == hh:
            loc = (ch, ht, v)
            break
    if loc is None:
        return {"exists": False, "hash": hh}
    ch, ht, v = loc
    base = {"exists": True, "on_chained": False, "chain_id": ch, "height": ht,
            "header_hash": hh, "tee": v.get("tee")}
    inc = _inclusion_impl({"chain_id": [ch], "height": [str(ht)]})
    if inc and inc.get("exists"):
        base.update({"on_chained": True, "y_height": inc["y_height"],
                     "included_root": inc["included_root"], "index": inc["index"],
                     "siblings": inc["siblings"],
                     "y_header": inc.get("y_header")})
    return base


def proof_by_hash_impl(hh: str):
    hh = (hh or "").lower()
    if not hh:
        return None
    _hit = XHH_INDEX.get(hh)
    if _hit is None:
        for (ch, ht), v in SRC.items():
            if (v.get("x_header_hash") or "").lower() == hh:
                _hit = (ch, ht)
                XHH_INDEX[hh] = _hit
                break
    if _hit is None:
        return None
    ch, ht = _hit
    v = SRC.get((ch, ht)) or {}
    yh, ji = v.get("y_height"), v.get("entry_index")
    rec = proof_store.get(yh, ji) if (yh is not None and ji is not None) else None
    if rec is None:
        rec = proof_store.get_provisional(ch, ht)
    return rec


def _get_spv_by_hash(self):
    q = parse_q(self)
    return spv_by_hash_impl(q.get("hash", ""))


def _get_proof_by_hash(self):
    q = parse_q(self)
    rec = proof_by_hash_impl(q.get("hash", ""))
    if rec:
        rec = dict(rec)
        rec["exists"] = True
        return rec
    return {"exists": False, "hash": q.get("hash", "")}


ROUTES = {
    ("GET", "/state"): lambda self: y_state(),
    ("GET", "/healthz"): lambda self: y_healthz(),
    ("GET", "/headers"): lambda self: [v["header"] | {"chain_url": v["chain_url"],
                                                      "x_header_hash": v.get("x_header_hash")}
                                       for v in SRC.values()],
    ("GET", "/header"): _get_header,
    ("GET", "/header_by_hash"): _get_header_by_hash,
    ("GET", "/spv_by_hash"): _get_spv_by_hash,
    ("GET", "/proof_by_hash"): _get_proof_by_hash,
    ("GET", "/y_block"): _get_y_block,
    ("GET", "/y_headers"): _get_y_headers,
    ("GET", "/proof"): _get_proof,
    ("GET", "/auth"): _get_auth,
    ("GET", "/inclusion"): _get_inclusion,
    ("GET", "/tree_y"): lambda self: (tree_y_path_by_hash(
        parse_q(self).get("hash", "")) or {"exists": False}),
    ("POST", "/submit_block"): lambda self, b: submit_block(b),
    ("POST", "/register"): lambda self, b: register(b),
    ("POST", "/authorize"): lambda self, b: _authorize_http(self, b),
    ("POST", "/seal"): lambda self, b: seal(b),
}
for (_m, _p), _h in list(ROUTES.items()):
    if _p != "/":
        ROUTES[(_m, "/v1" + _p)] = _h


def _graceful_exit(signum, frame):
    try:
        with _LOCK:
            _flush_pending_locked(force=True)
            save_state()
        print(f"[{Y['id']}] got signal {signum}: pending entries sealed and persisted, exiting", flush=True)
    except Exception as e:
        print(f"[{Y['id']}] sealing before exit failed: {e}", flush=True)
    finally:
        os._exit(0)


def _assert_mode_consistent():
    _tee = CFG.get("tee") or {}
    if _MODE == "tee" and not _tee:
        raise SystemExit(
            f"[{Y['id']}] refusing to start: proof_mode=tee but no TEE multisig configured"
            f" (params.tee_enabled is not true).\n"
            f"  the tee mode does **not verify SNARK** => the multisig is the only proof path; missing config means nothing is verified.\n"
            f"  choose one: (1) set params.tee_enabled to true and run tee/keygen.py;\n"
            f"           (2) switch to DEMO_PROOF_MODE=zk (verify ZK proofs only).")
    if _MODE == "both" and not _tee:
        raise SystemExit(
            f"[{Y['id']}] refusing to start: proof_mode=both but no TEE multisig configured;"
            f" dual proof would degrade to a single path.\n"
            f"  both means both are required. For ZK only, set DEMO_PROOF_MODE=zk explicitly;\n"
            f"  for TEE, set params.tee_enabled to true and run tee/keygen.py.")
    if _MODE in ("tee", "both"):
        _reg = _tee.get("bls_pubkeys") or {}
        if len(_reg) < int(_tee.get("t") or 0):
            raise SystemExit(
                f"[{Y['id']}] refusing to start: the multisig registry has {len(_reg)} members,"
                f"fewer than quorum t={_tee.get('t')}.")


def main():
    _assert_mode_consistent()
    signal.signal(signal.SIGTERM, _graceful_exit)
    signal.signal(signal.SIGINT, _graceful_exit)
    print(f"[{Y['id']}] port={Y['port']}  y_pubkey(public)={Y_PUB.hex()[:20]}...")
    _t = CFG.get("tee") or {}
    print(f"[{Y['id']}] proof mode={_MODE}"
          + (f" (multisig {len(_t.get('bls_pubkeys') or {})} members / "
             f"quorum {_t.get('t')} / backend={_t.get('backend')})"
             if _t else " (no TEE config)"))
    print(f"[{Y['id']}] data dir={PATHS['data_root']}  zk_binius={PATHS.get('zk_exe') or '-'}")
    print("        y stores x headers + markers + TEE multisig (zk/both modes also store proofs as s{y_height}_{j}.json in the same dir)")
    print(f"        sealing policy: "
          + (f"seal {BLOCK_INTERVAL:g}s after an entry arrives (/seal seals immediately)"
             if BLOCK_INTERVAL > 0 else "seal on every entry")
          + f"; max {MAX_ENTRIES} entries per block")
    if BLOCK_INTERVAL > 0:
        threading.Thread(target=_sealer_loop, daemon=True).start()
    serve(Y["port"], ROUTES, Y.get("bind_host") or "0.0.0.0",
          internal_only={"/authorize", "/submit_block", "/register", "/seal"})


if __name__ == "__main__":
    main()
