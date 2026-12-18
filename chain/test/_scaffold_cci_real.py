import os
import shutil
import sys
import tempfile

_CHAIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _CHAIN_DIR)

os.environ["DEMO_SIM_KEYFILE"] = os.path.join(tempfile.mkdtemp(prefix="poc_sim_"), "sim_key.json")

HERE = _CHAIN_DIR
CFG_PATH = os.path.join(HERE, "..", "config.y.json")
os.environ.setdefault("POC_ALLOW_NOPROOF", "1")
os.environ["DEMO_ZKP_BACKEND"] = "python-noproof"
os.environ.setdefault("POC_ALLOW_SIM", "1")
os.environ.setdefault("DEMO_TEE_BACKEND", "sim")

DATA = os.path.join(tempfile.gettempdir(), "demo_test", "cci_real")
shutil.rmtree(DATA, ignore_errors=True)
if os.path.isdir(DATA):
    shutil.rmtree(DATA)
os.makedirs(DATA, exist_ok=True)
import json as _json
_iso = _json.load(open(CFG_PATH, encoding="utf-8"))
_iso["node"]["data_root"] = os.path.join(DATA, "y")
_iso["storage"]["root"] = DATA
_kfdir = os.path.join(DATA, "y")
os.makedirs(_kfdir, exist_ok=True)
import keyfile as _kfm, config as _cfgm
from secp256k1 import privkey_to_pubkey as _p2p
_k = _kfm.load_or_create(_kfdir, "y", cfg=_iso)
_iso["y"]["pubkey"] = _p2p(_kfm.derive_node_priv(
    _k["node_salt"], "y", _cfgm.N_ORDER)).hex()
_iso_cfg = os.path.join(DATA, "config.y.json")
with open(_iso_cfg, "w", encoding="utf-8") as _f:
    _json.dump(_iso, _f, ensure_ascii=False, indent=2)
os.environ["DEMO_CONFIG"] = _iso_cfg

import config as C
from model import (UTXO as UTXO_cls, tx_path_sparse, verify_merkle_path,
                   recipient_from_json, Transaction, TxIn, TxOut)
from chain import derive_user_priv, derive_user_pub
import chain as CH
from zkcore import zkp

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
YN.TREE_Y_ROOT = None
YN.SPENT_NONCES.clear()

CFG = C.load(CFG_PATH)
CFG_X = {cid: C.load(os.path.join(HERE, "..", f"config.{cid}.json"))
         for cid in ("x1", "x2", "x3")}


def _patch_dir(cid):
    new = dict(CFG_X[cid]["chain_cfg"])
    new["data_root"] = os.path.join(DATA, cid)
    os.makedirs(new["data_root"], exist_ok=True)
    return new


def new_chain(cid):
    c = CH.XChain(CFG_X[cid], _patch_dir(cid), log=lambda *a, **k: None)
    c.y_inproc = lambda path, obj: {
        "/inclusion": lambda: YN._inclusion_impl(
        {"chain_id": [obj["chain_id"]], "height": [str(obj["height"])]}),
        "/state": lambda: YN.y_state(),
        "/y_headers": lambda: YN.y_headers_impl(int(obj["from"]), int(obj["to"])),
        "/auth": lambda: YN.auth_inclusion_impl({"hash": obj["hash"]}),
    }.get(path, lambda: None)()
    return c


X = {cid: new_chain(cid) for cid in ("x1", "x2", "x3")}
x1, x2 = X["x1"], X["x2"]
for cid in ("x1", "x2", "x3"):
    YN.register({"chain_id": cid, "url": f"http://127.0.0.1:{9000}"})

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
                            "proof": blk.proof, "tee": getattr(blk, "tee", None),
                            "auths": getattr(blk, "auths", []),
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
    blk = chain_id.pack_block(submit_to_y=False)
    chain_id._prove_and_submit_one(blk.height)
    if not submit:
        return blk, None
    return blk, submit_to_y(chain_id, blk)


def spv_import(dst, src, blk, txid_hex, index):
    assert (src.chain_id, blk.height) in YN.SRC, "level-1 SPV: y did not accept the source block"
    leaves = blk.leaves()
    assert txid_hex in leaves, "the tx is not in the block"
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
