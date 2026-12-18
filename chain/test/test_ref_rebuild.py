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

DATA = os.path.join(tempfile.gettempdir(), "demo_test", "ref_rebuild")
shutil.rmtree(DATA, ignore_errors=True)
os.makedirs(DATA, exist_ok=True)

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
_iso_cfg = os.path.join(DATA, "config.y.json")
with open(_iso_cfg, "w", encoding="utf-8") as _f:
    _json.dump(_iso, _f, ensure_ascii=False, indent=2)
os.environ["DEMO_CONFIG"] = _iso_cfg

import config as C
from model import (UTXO as UTXO_cls, tx_path_sparse, verify_merkle_path,
                   recipient_from_json, Transaction, TxIn, TxOut)
from chain import derive_user_priv, derive_user_pub
from zkcore import step_xaddr as SXA
import chain as CH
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

CFG_X = {cid: C.load(os.path.join(HERE, "..", f"config.{cid}.json"))
         for cid in ("x1", "x2")}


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
                            "header": {"chain_id": chain_id.chain_id,
                                       "height": blk.height,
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
    chain_id.submit(tx)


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
    assert u is not None, f"{from_uid}@{chain_id.chain_id} has no UTXO large enough"
    ti = TxIn(u.txid, u.index, u.chain_id, pub)
    tx = Transaction([ti], [TxOut(a, t.encode(), d) for t, a, d in outs],
                     remark, chain_id=chain_id.chain_id)
    tx.sign_inputs(priv)
    chain_id.submit(tx)


def mine(chain_id):
    blk = chain_id.pack_block(submit_to_y=False)
    chain_id._prove_and_submit_one(blk.height)
    return blk, submit_to_y(chain_id, blk)


def spv_import(dst, src, blk, txid_hex, index):
    assert (src.chain_id, blk.height) in YN.SRC
    leaves = blk.leaves()
    j = leaves.index(txid_hex)
    path, sides = tx_path_sparse(leaves, j)
    assert verify_merkle_path(txid_hex, path, sides, blk.txroot)
    out = blk.txs[j].outputs[index].to_json()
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


def main():
    print("== scenario: x1 emits a CCO(x2) -> x2 imports and spends it (a CCI block) -> after deleting imp_ it still rebuilds from r/s ==")
    x1, x2 = new_chain("x1"), new_chain("x2")
    for _cid in ("x1", "x2"):
        YN.register({"chain_id": _cid, "url": "http://127.0.0.1:9000"})

    mint(x1, "alice", 600000)
    mine(x1)
    spend(x1, "alice", [("bob", 600000, "x2")], "cco-to-x2")
    b_src, _ = mine(x1)
    if YN.PENDING:
        YN.seal({})
    cco = [(t.txid.hex(), k) for t in b_src.txs
           for k, o in enumerate(t.outputs) if o.dst == "x2"][0]
    u = spv_import(x2, x1, b_src, cco[0], cco[1])
    check("x2 imported 1 cross-chain UTXO", u.amount == 600000, f"amount={u.amount}")

    spend(x2, "bob", [("dave", 600000, "x2")], "spend-cci")
    blk, rep = mine(x2)
    check("the CCI block is accepted by y", rep.get("accepted") is True, str(rep))
    h = blk.height

    names = x2.store.list_ref()
    r_name, s_name = f"r{h}_0.json", f"s{h}_0.json"
    check("both the r and s files are on disk", r_name in names and s_name in names, str(names))
    check("imp_ is deleted (the unspent set is empty)",
          not any(n.startswith("imp_") for n in names), str(names))
    check("the in-memory imported map is empty too", not x2.imported, str(x2.imported))
    _r = x2.store.load_ref(r_name)
    _s = x2.store.load_ref(s_name)
    check("r carries state_digest/state_binding/state_header_hash",
          bool(_r.get("state_digest") and _r.get("state_binding")
               and _r.get("state_header_hash")))
    check("s carries state_digest/state_binding/state_header_hash",
          bool(_s.get("state_digest") and _s.get("state_binding")
               and _s.get("state_header_hash")))
    check("both digests bind to the same source block hash",
          _r["state_header_hash"] == _s["state_header_hash"] == _r["src_hash"])

    rec = x2._read_ref_pair(h, 0)
    check("_read_ref_pair rebuilds it", rec is not None)
    if rec:
        check("the rebuilt amount/txid/index/src match the chain",
              (rec["amount"], rec["txid"], rec["index"], rec["src"])
              == (600000, cco[0], cco[1], "x1"),
              str({k: rec[k] for k in ("amount", "src", "index")}))
        check("the rebuilt SPV path has length TXDEPTH",
              len(rec["tx_sib"]) == SXA.TXDEPTH,
              f"len={len(rec['tx_sib'])} expected={SXA.TXDEPTH}")

    try:
        crefs = x2._collect_cci_refs(blk.txs, height=h)
        ok3 = crefs is not None and crefs[0] and crefs[0][0]["src"] == "x1"
        err3 = ""
    except Exception as e:
        ok3, err3, crefs = False, f"{type(e).__name__}: {e}", None
    check("with imp_ gone, _collect_cci_refs rebuilds the witness from r/s", ok3, err3)

    orig_r = _json.load(open(x2.store.ref_path(r_name), encoding="utf-8"))
    bad = _json.loads(_json.dumps(orig_r))
    bad["src_tx"]["out"][0]["amount"] = int(bad["src_tx"]["out"][0]["amount"]) + 1
    x2.store.save_ref(r_name, bad)
    check("after tampering with the amount _read_ref_pair refuses", x2._read_ref_pair(h, 0) is None)
    try:
        x2._collect_cci_refs(blk.txs, height=h)
        ok4, err4 = False, "no error was raised"
    except CH.ChainError as e:
        ok4, err4 = getattr(e, "code", "") == "CCI_MISSING", str(e)
    check("after tampering, proving reports CCI_MISSING (a deterministic failure class)", ok4, err4)

    leg = _json.loads(_json.dumps(orig_r))
    for k in ("state_digest", "state_binding", "state_header_hash"):
        leg.pop(k, None)
    x2.store.save_ref(r_name, leg)
    rec_leg = x2._read_ref_pair(h, 0)
    up = x2.store.load_ref(r_name)
    check("an old-format file (no digest) is accepted after recomputing the content and gets upgraded",
          rec_leg is not None and bool(up.get("state_digest"))
          and bool(up.get("state_binding")))
    x2.store.save_ref(r_name, orig_r)
    check("after restoring the original file the rebuild still works", x2._read_ref_pair(h, 0) is not None)

    bal_before = x2.balance
    n_before = len(x2.blocks)
    _calls = []
    _orig_prune = CH.XChain._prune_decl_nonces

    def _spy(self, hh):
        _calls.append(int(hh))
        return _orig_prune(self, hh)

    CH.XChain._prune_decl_nonces = _spy
    try:
        x2b = new_chain("x2")
    finally:
        CH.XChain._prune_decl_nonces = _orig_prune
    check("the block count matches after a restart", len(x2b.blocks) == n_before,
          f"{len(x2b.blocks)} vs {n_before}")
    check("the balance matches after a restart (the cross-chain import was restored from r/s)",
          x2b.balance == bal_before, f"{x2b.balance} vs {bal_before}")
    check("no missing CCI after the restart", x2b._missing_cci == 0, str(x2b._missing_cci))
    check("the replay path applies the ticket-number trimming (same rule as block building)",
          bool(_calls) and _calls[-1] == n_before, str(_calls))

    st = {"submitted_height": 0,
          "z0": {"utxo_root": "ab" * 32, "height": "01", "tx_count": "01"}}
    st["state_header_hash"] = x2b.blocks[0].hash.hex()
    st["state_digest"] = CH.state_digest(st)
    st["state_binding"] = CH.state_binding(st, st["state_header_hash"])
    x2b.store.save_state(st)
    x2b.submitted_height = -1
    x2b._load_submission_state()
    check("a valid state.json is accepted", x2b.submitted_height == 0,
          str(x2b.submitted_height))

    st2 = _json.loads(_json.dumps(st))
    st2["z0"]["utxo_root"] = "cd" * 32
    x2b.store.save_state(st2)
    x2b.submitted_height = -1
    x2b._load_submission_state()
    check("tampering with z0 (the cumulative root) => digest mismatch => rejected", x2b.submitted_height == -1,
          str(x2b.submitted_height))

    st3 = _json.loads(_json.dumps(st))
    st3.pop("state_binding", None)
    x2b.store.save_state(st3)
    x2b.submitted_height = -1
    x2b._load_submission_state()
    check("a missing state_binding => rejected (fail-closed)", x2b.submitted_height == -1,
          str(x2b.submitted_height))

    m = x2.user_master
    pub = derive_user_pub(m, "bob")
    ti1 = TxIn(bytes.fromhex(cco[0]), cco[1], "x1", pub)
    ti2 = TxIn(bytes.fromhex(cco[0]), cco[1], "x3", pub)
    t1 = Transaction([ti1], [TxOut(1, b"bob", "x2")], "dup-a", chain_id="x2")
    t2 = Transaction([ti2], [TxOut(1, b"bob", "x2")], "dup-b", chain_id="x2")
    try:
        x2._assert_block_provable([t1, t2])
        ok6, err6 = False, "no error was raised"
    except CH.ChainError as e:
        ok6, err6 = getattr(e, "code", "") == "DUP_INPUT", str(e)
    check("same-source outputs inside a block are deduped by xin_key (cross-source-chain spoofing)", ok6, err6)

    print("\npassed {} / failed {}".format(len(PASS), len(FAIL)))
    if FAIL:
        print("failures: ", FAIL)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
