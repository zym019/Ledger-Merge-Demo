import copy
import os
import shutil
import sys
import tempfile

_CHAIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _CHAIN_DIR)

HERE = _CHAIN_DIR
CFG_PATH = os.path.join(HERE, "..", "config.y.json")
os.environ.setdefault("POC_ALLOW_NOPROOF", "1")
os.environ["DEMO_ZKP_BACKEND"] = "python-noproof"
os.environ.setdefault("DEMO_TEE_BACKEND", "sim")
os.environ.setdefault("POC_ALLOW_SIM", "1")

DATA = os.path.join(tempfile.gettempdir(), "demo_test", "tee_verify")
if os.path.isdir(DATA):
    shutil.rmtree(DATA)
os.makedirs(DATA, exist_ok=True)
os.environ["DEMO_SIM_KEYFILE"] = os.path.join(DATA, "sim_key.json")
import json as _json
_iso = _json.load(open(CFG_PATH, encoding="utf-8"))
_iso["node"]["data_root"] = os.path.join(DATA, "y")
_iso["storage"]["root"] = DATA
_kfdir = os.path.join(DATA, "y")
os.makedirs(_kfdir, exist_ok=True)
import keyfile as _kfm, config as _cfgm
from secp256k1 import privkey_to_pubkey as _p2p
_k = _kfm.load_or_create(_kfdir, "y", cfg=(_iso.get("node") or {}))
_iso["y"]["pubkey"] = _p2p(_kfm.derive_node_priv(
    _k["node_salt"], "y", _cfgm.N_ORDER)).hex()

from model import fq_to_hex as _fq2hex, blake3_hash as _ph
_iso["genesis_bal_commit"] = {}
for _cid in ("x1", "x2", "x3"):
    _kd = os.path.join(DATA, _cid)
    os.makedirs(_kd, exist_ok=True)
    _kx = _kfm.load_or_create(_kd, _cid, with_bal=True,
                              cfg=(_cfgm.load_named(_cid).get("node") or {}))
    from model import slot_hex as _slot_hex2
    _iso["genesis_bal_commit"][_cid] = _fq2hex(
        _ph([int(0), _slot_hex2(_kx["bal_salt"])]))

_iso_cfg = os.path.join(DATA, "config.y.json")
with open(_iso_cfg, "w", encoding="utf-8") as _f:
    _json.dump(_iso, _f, ensure_ascii=False, indent=2)
os.environ["DEMO_CONFIG"] = _iso_cfg

import config as C
from zkcore.merkle import compute_path_sparse
from model import (Transaction, TxIn, TxOut, UTXO as UTXO_cls,
                   fq_to_hex, blake3_hash, mark_digest, recipient_from_json,
                   tx_path_sparse, tx_tree_root_sparse,
                   verify_merkle_path, xin_key, xout_key)
from chain import derive_user_priv, derive_user_pub
import bls_multisig
import chain as CH
from zkcore import step_xaddr as SXA
import tee_sim
import tee_verify as TV
import y_node as YN
import storage as _ST
import proof_store as _PS

YN.STORE = _ST.Storage(os.path.join(DATA, "y"))
_PS.set_data_dir(YN.STORE.data_dir)
for _d in (YN.Y_BLOCKS, YN.PENDING):
    _d.clear()
for _m in (YN.SRC, YN.CHAINS, YN.UTXO_ROOT, YN.XOUT_ROOT, YN.XIN_ROOT, YN.AUTH_ROOT):
    _m.clear()
YN.TREE_Y_LEAVES.clear()
YN.TREE_Y_ROOTS.clear()
YN.TREE_Y_ROOT_INDEX.clear()
YN.TREE_Y_TREE = None
YN.TREE_Y_ROOT = None
YN.SPENT_NONCES.clear()

CFG = C.load(_iso_cfg)
_TEE_STATE = os.path.join(DATA, "tee_state")
if str(CFG.get("tee", {}).get("backend") or "sim") == "http":
    import _tee_instances
    _eps, _procs = _tee_instances.start(
        _TEE_STATE, y_pubkey=getattr(YN, "Y_PUB", b"").hex() if getattr(YN, "Y_PUB", None) else None)
    CFG["tee"]["endpoints"] = dict(_eps)
    if isinstance(CFG.get("tee"), dict):
        CFG["tee"]["state_dir"] = _TEE_STATE
    print(f"[scaffold] standalone TEE instances are up: {",".join(sorted(_eps))} @9411-9414 (state {_TEE_STATE})")

PUBKEYS = dict(CFG["tee"]["bls_pubkeys"])
QUORUM = int(CFG["tee"]["t"])
CFG_X = {cid: C.load(os.path.join(HERE, "..", f"config.{cid}.json"))
         for cid in ("x1", "x2", "x3")}
if "_eps" in dir():
    for _c in CFG_X.values():
        if isinstance(_c.get("tee"), dict):
            _c["tee"] = dict(_c["tee"])
            _c["tee"]["endpoints"] = dict(_eps)
            _c["tee"]["state_dir"] = _TEE_STATE

for _c in CFG_X.values():
    _c["y_pubkey_hex"] = YN.Y_PUB.hex()
    _c["y_pubkey_bytes"] = YN.Y_PUB
    (_c.get("y") or {})["pubkey"] = YN.Y_PUB.hex()


from secp256k1 import verify as _vfy
_yh_orig = YN.y_headers_impl


def _yh_checked(h0, h1):
    r = _yh_orig(h0, h1)
    for _e in (r.get("y_headers") or []):
        _h, _core, _sig = int(_e[0]), _e[1], str(_e[2] or "")
        _ok = bool(_sig) and _vfy(YN.Y_PUB, YN.y_block_digest(_core),
                                  bytes.fromhex(_sig))
        if not _ok:
            print(f"[ytest] FAIL y h{_h} has an invalid signature (len={len(_sig)})"
                  f" pub={YN.Y_PUB.hex()[:16]}…")
    return r


YN.y_headers_impl = _yh_checked


def _patch_dir(cid):
    new = dict(CFG_X[cid]["chain_cfg"])
    new["data_root"] = os.path.join(DATA, cid)
    _k1 = _kfm.load_or_create(new["data_root"], cid, with_bal=True,
                               cfg=(_cfgm.load_named(cid).get("node") or {}))
    CFG_X[cid]["node_salt"] = _k1["node_salt"]
    CFG_X[cid]["genesis_bal_commit"] = _fq2hex(
        _ph([int(0), int(int(_k1["bal_salt"], 16))]))
    new.pop("genesis_bal_commit", None)
    if isinstance(CFG.get("tee"), dict):
        new["tee"] = dict(CFG["tee"])
    CFG_X[cid].setdefault("salt", (CFG_X[cid].get("node") or {}).get("salt"))
    CFG_X[cid]["node"] = dict(CFG_X[cid].get("node") or {},
                              data_root=new["data_root"])
    os.makedirs(new["data_root"], exist_ok=True)
    _kx = _kfm.load_or_create(new["data_root"], cid, with_bal=True,
                               cfg=(_cfgm.load_named(cid).get("node") or {}))
    from model import slot_hex as _slot_hex
    from zkcore.hashing import hash_elems as _hash_elems
    new["genesis_bal_commit"] = fq_to_hex(_hash_elems(
        [int(0), _slot_hex(_kx["bal_salt"])]))
    return new


SUBMIT_LOG = {}


def _inproc_submit(c, blk):
    res = YN.submit_block({
        "header": {"chain_id": c.chain_id, "height": blk.height,
                   "prev": blk.prev_hex, "txroot": blk.txroot,
                   "ts": int(blk.ts),
                   "mark": getattr(blk, "mark", None)},
        "proof": blk.proof, "tee": getattr(blk, "tee", None),
        "auths": getattr(blk, "auths", []), "chain_url": ""})
    SUBMIT_LOG[(c.chain_id, blk.height)] = res
    return bool(res.get("accepted"))


def new_chain(cid):
    c = CH.XChain(CFG_X[cid], _patch_dir(cid), log=lambda *a, **k: None)
    c.y_inproc = lambda path, obj: {
        "/inclusion": lambda: YN._inclusion_impl(
        {"chain_id": [obj["chain_id"]], "height": [str(obj["height"])]}),
        "/state": lambda: YN.y_state(),
        "/y_headers": lambda: YN.y_headers_impl(int(obj["from"]), int(obj["to"])),
        "/auth": lambda: YN.auth_inclusion_impl({"hash": obj["hash"]}),
    }.get(path, lambda: None)()
    c.submit_to_y = lambda blk, _c=c: _inproc_submit(_c, blk)
    c.registered = True
    return c


X = {cid: new_chain(cid) for cid in ("x1", "x2", "x3")}
x1, x2 = X["x1"], X["x2"]
for cid in X:
    YN.register({"chain_id": cid, "url": "http://127.0.0.1:9000"})

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def y_auth(op, chain_id, amount):
    r = YN.authorize({"op": op, "chain_id": chain_id, "amount": int(amount)})
    YN.seal({})
    return {"payload": r["auth"]["payload"]}


def submit_to_y(chain_id, blk):
    return YN.submit_block({"chain_id": chain_id.chain_id, "height": blk.height,
                            "header": {"chain_id": chain_id.chain_id, "height": blk.height,
                                       "prev": blk.prev_hex, "txroot": blk.txroot,
                                       "ts": int(blk.ts),
                                       "mark": getattr(blk, "mark", None)},
                            "proof": blk.proof, "tee": blk.tee, "auths": blk.auths,
                            "chain_url": ""})


def mint(chain_id, to_uid, amount, remark="mint"):
    auth = y_auth("mint", chain_id.chain_id, amount)
    tx = Transaction([], [TxOut(amount, to_uid.encode(), chain_id.chain_id)],
                     remark, auth, chain_id=chain_id.chain_id)
    return chain_id.submit(tx), tx


def find_utxo(chain_id, handle, min_amt):
    hb = handle.encode()
    best = None
    for u in chain_id.utxos.values():
        if (u.dst == chain_id.chain_id and u.addr == hb and u.amount >= min_amt
                and u.key() not in chain_id.spent):
            if best is None or u.amount < best.amount:
                best = u
    return best


def spend(chain_id, from_uid, outs, remark):
    m = chain_id.user_master
    priv, pub = derive_user_priv(m, from_uid), derive_user_pub(m, from_uid)
    total = sum(a for _, a, _ in outs)
    u = find_utxo(chain_id, from_uid, total)
    assert u is not None, f"{from_uid}@{chain_id.chain_id} does not have enough UTXO"
    ti = TxIn(u.txid, u.index, u.chain_id, pub)
    tx = Transaction([ti], [TxOut(a, t.encode(), d) for t, a, d in outs],
                     remark, chain_id=chain_id.chain_id)
    tx.sign_inputs(priv)
    return chain_id.submit(tx), tx


def mine(chain_id, submit=True):
    blk = chain_id.pack_block()
    if not submit:
        return blk, None
    chain_id._prove_and_submit_one(blk.height)
    return chain_id.blocks[blk.height], SUBMIT_LOG.get((chain_id.chain_id, blk.height))


def spv_import(dst, src, blk, txid_hex, index):
    assert (src.chain_id, blk.height) in YN.SRC, "level-1 SPV: y did not accept the source block"
    leaves = blk.leaves()
    j = leaves.index(txid_hex)
    path, sides = tx_path_sparse(leaves, j)
    assert verify_merkle_path(txid_hex, path, sides, blk.txroot), "level-2 SPV failed"
    out = blk.txs[j].outputs[index].to_json()
    assert out["dst"] == dst.chain_id, "the output dst is not this chain"
    u = UTXO_cls(src.chain_id, bytes.fromhex(txid_hex), index, out["amount"],
                 recipient_from_json(out.get("addr") or out.get("pubkey")), out["dst"])
    dst.utxos[u.key()] = u
    dst.imported.append({"ref": u.txid.hex(), "index": u.index,
                         "src": src.chain_id, "spv_height": blk.height,
                         "tx_sib": path, "tx_index": j,
                         "src_tx": blk.txs[j].to_json()})
    _h = blk.header()
    dst.src_headers[(src.chain_id, blk.height)] = {
        "hash": _h["hash"], "prev": _h["prev"], "chain_id": src.chain_id,
        "height": blk.height, "txroot": _h["txroot"],
        "mark": getattr(blk, "mark", None)}
    return u


def bal_hex(cid, amount):
    return fq_to_hex(blake3_hash([int(amount), X[cid].bal_salt]))


def tee_ok(blk):
    t = getattr(blk, "tee", None)
    if not t or not t.get("multisig"):
        return False
    bh = mark_digest(blk.chain_id, blk.height, blk.prev_hex, blk.txroot,
                     blk.ts, blk.mark)
    return bls_multisig.verify_registered(PUBKEYS, t.get("signers"), bh,
                                          bytes.fromhex(t["multisig"]), QUORUM)


for _nm in ("x1", "x2", "x3"):
    _obj = globals().get(_nm)
    if _obj is not None:
        _obj.registered = True
