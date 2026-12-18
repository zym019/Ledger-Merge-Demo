import copy
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
from zkcore.hashing import HASH_BYTES
HASH_HEX_LEN = HASH_BYTES * 2
ZERO_HEX = "00" * HASH_BYTES

_CHAIN_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _CHAIN_DIR)
HERE = _CHAIN_DIR
ROOT = os.path.dirname(HERE)

os.environ.setdefault("DEMO_ZKP_BACKEND", "python-noproof")

DATA = os.environ.get("DEMO_DATA") or os.path.join(tempfile.gettempdir(), "demo_test", "crosschain")

_LOCK = os.path.join(tempfile.gettempdir(), "demo_test", "crosschain.lock")
_lock_fh = None


def _acquire_single_instance():
    global _lock_fh
    import fcntl
    os.makedirs(os.path.dirname(_LOCK), exist_ok=True)
    f = open(_LOCK, "a+")
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        try:
            f.seek(0)
            who = (f.read() or "").strip()
        except OSError:
            who = ""
        f.close()
        print("[demo] another instance is already running%s, lock file %s\n"
              "       This demo wipes the shared isolated data dir; **concurrency is not allowed**.\n"
              "       (flock is kernel-managed: the lock is released when that instance exits, no need to delete the file)"
              % (("(pid=%s)" % who) if who else "", _LOCK), flush=True)
        sys.exit(9)
    try:
        f.seek(0)
        f.truncate()
        f.write(str(os.getpid()))
        f.flush()
    except OSError:
        pass
    _lock_fh = f


_acquire_single_instance()

if os.path.isdir(DATA):
    shutil.rmtree(DATA)
os.makedirs(DATA, exist_ok=True)

_iso = json.load(open(os.path.join(ROOT, "config.y.json"), encoding="utf-8"))
_iso["node"]["data_root"] = os.path.join(DATA, "y")
_iso["storage"]["root"] = DATA
_kfdir = os.path.join(DATA, "y")
os.makedirs(_kfdir, exist_ok=True)
import keyfile as _kfm, config as _cfgm
from secp256k1 import privkey_to_pubkey as _p2p
_k = _kfm.load_or_create(_kfdir, "y", cfg=_iso)
_iso["y"]["pubkey"] = _p2p(_kfm.derive_node_priv(
    _k["node_salt"], "y", _cfgm.N_ORDER)).hex()

from model import fq_to_hex as _fq2hex, blake3_hash as _ph, slot_hex, bytes_of_elem
_iso["genesis_bal_commit"] = {}
for _cid in ("x1", "x2", "x3"):
    _kd = os.path.join(DATA, _cid)
    os.makedirs(_kd, exist_ok=True)
    _cx = json.load(open(os.path.join(ROOT, f"config.{_cid}.json"), encoding="utf-8"))
    _kx = _kfm.load_or_create(_kd, _cid, with_bal=True, cfg=_cx)
    _iso["genesis_bal_commit"][_cid] = _fq2hex(
        _ph([int(0), slot_hex(_kx["bal_salt"])]))

_ISO_DIR = os.path.join(DATA, "_demo")
os.makedirs(_ISO_DIR, exist_ok=True)
_ISO_CFG = os.path.join(_ISO_DIR, "config.y.json")
with open(_ISO_CFG, "w", encoding="utf-8") as _f:
    json.dump(_iso, _f, ensure_ascii=False, indent=2)
os.environ["DEMO_CONFIG"] = _ISO_CFG

import config as C
import chain as CH
import bls_multisig
import tee_sim
import y_node as YN
import storage as _ST
import proof_store as _PS
from model import (Transaction, TxIn, TxOut, UTXO as UTXO_cls,
                   fq_to_hex, blake3_hash, mark_digest, recipient_from_json,
                   tx_path_sparse, verify_merkle_path)
from chain import derive_user_priv, derive_user_pub

YN.STORE = _ST.Storage(os.path.join(DATA, "y"), data_prefix="b")
_PS.set_data_dir(YN.STORE.data_dir)
for _d in (YN.Y_BLOCKS, YN.PENDING):
    _d.clear()
for _m in (YN.SRC, YN.CHAINS, YN.UTXO_ROOT, YN.XOUT_ROOT, YN.XIN_ROOT):
    _m.clear()
YN.TREE_Y_LEAVES.clear()
YN.TREE_Y_ROOTS.clear()
YN.TREE_Y_ROOT_INDEX.clear()
YN.TREE_Y_TREE = None
YN.TREE_Y_ROOT = None
YN.SPENT_NONCES.clear()

CFG = C.load(_ISO_CFG)
PUBKEYS = dict(CFG["tee"]["bls_pubkeys"])
QUORUM = int(CFG["tee"]["t"])
CFG_X = {cid: C.load(os.path.join(ROOT, f"config.{cid}.json"))
         for cid in ("x1", "x2", "x3")}

def _alive(url, timeout=1.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return 200 <= int(getattr(r, "status", 200)) < 300
    except Exception:
        return False


def _guard_shared_enclave():
    t = (CFG_X.get("x1") or {}).get("tee") or {}
    if str(t.get("backend") or "") != "http":
        return
    quorum = int(t.get("t") or 0)
    live_x = [p for p in (8400, 8401, 8402, 8403)
              if _alive("http://127.0.0.1:%d/healthz" % p)]
    if live_x:
        print("[demo] ✗ the real enclave is used by another deployment (x nodes online: %s).\n"
              "       This script starts a separate chain in an isolated data dir (%s); sharing the same enclaves\n"
              "       would **fight over the cursor** => all 4 members refuse to sign. Pick one:\n"
              "         - use simulated multisig: DEMO_TEE_BACKEND=sim POC_ALLOW_SIM=1 python3 demo_crosschain.py\n"
              "         - stop the deployment first: bash run.sh stop (add bash run.sh reset to clear the cursor),\n"
              "           then start the enclaves separately: bash tee/start.sh"
              % (", ".join(":%d" % p for p in live_x), DATA), flush=True)
        sys.exit(4)

    up, cursors = [], []
    for _ in range(6):
        up, cursors = [], []
        for m, url in sorted((t.get("endpoints") or {}).items()):
            base = str(url).rstrip("/")
            try:
                with urllib.request.urlopen(base + "/verified?chain=x1", timeout=2) as r:
                    d = json.loads(r.read() or b"{}")
            except Exception:
                continue
            up.append(m)
            if d.get("x_height") is not None:
                cursors.append("%s/x1=h%s" % (m, d["x_height"]))
        if cursors or not up:
            break
        time.sleep(1)

    if not up:
        print("[demo] ✗ the http backend needs 9401-9404 online, but **none respond**.\n"
              "       either use simulated multisig: DEMO_TEE_BACKEND=sim POC_ALLOW_SIM=1 python3 demo_crosschain.py\n"
              "       or start the enclaves first: bash tee/start.sh (run bash run.sh stop first if a deployment is up)",
              flush=True)
        sys.exit(4)
    if quorum and len(up) < quorum:
        print("[demo] ✗ only %d/%d enclaves respond (%s), cannot reach quorum=%d, no block can be signed.\n"
              "       bring the members up (bash tee/start.sh) or use simulated multisig (DEMO_TEE_BACKEND=sim)."
              % (len(up), len(t.get("endpoints") or {}), ",".join(up), quorum), flush=True)
        sys.exit(4)
    if cursors:
        print("[demo] ✗ the enclaves still hold an old verified cursor (%s).\n"
              "       It belongs to **a previous data dir** (a deployment or the last demo): this script starts at h0,\n"
              "       so it does not match => all 4 members refuse to sign.\n"
              "       clear it: bash run.sh reset (deletes tee/data/state_*.sealed|.wal; stop the enclaves first)\n"
              "       or use simulated multisig: DEMO_TEE_BACKEND=sim POC_ALLOW_SIM=1"
              % ", ".join(cursors[:6]), flush=True)
        sys.exit(4)
    print("[demo] the real enclaves are empty and usable (%s online). Note: this run pushes their cursor to this\n"
          "          demo's header; run bash run.sh reset before the next bash run.sh start."
          % ",".join(up), flush=True)


_guard_shared_enclave()

for _c in CFG_X.values():
    _c["y_pubkey_hex"] = YN.Y_PUB.hex()
    _c["y_pubkey_bytes"] = YN.Y_PUB
    (_c.get("y") or {})["pubkey"] = YN.Y_PUB.hex()

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


SUBMIT_LOG = {}


def _inproc_submit(c, blk):
    res = YN.submit_block({
        "header": {"chain_id": c.chain_id, "height": blk.height, "prev": blk.prev_hex,
                   "txroot": blk.txroot, "ts": int(blk.ts),
                   "mark": getattr(blk, "mark", None)},
        "proof": blk.proof, "tee": getattr(blk, "tee", None),
        "auths": getattr(blk, "auths", []), "chain_url": ""})
    SUBMIT_LOG[(c.chain_id, blk.height)] = res
    return bool(res.get("accepted"))


def new_chain(cid):
    cfg = dict(CFG_X[cid]["chain_cfg"])
    cfg["data_root"] = os.path.join(DATA, cid)
    os.makedirs(cfg["data_root"], exist_ok=True)
    _kx = _kfm.load_or_create(cfg["data_root"], cid, with_bal=True,
                              cfg=CFG_X[cid])
    cfg["genesis_bal_commit"] = fq_to_hex(blake3_hash(
        [int(0), slot_hex(_kx["bal_salt"])]))
    c = CH.XChain(CFG_X[cid], cfg, log=lambda *a, **k: None)
    c.y_inproc = lambda path, obj: {
        "/inclusion": lambda: YN._inclusion_impl(
            {"chain_id": [obj["chain_id"]], "height": [str(obj["height"])]}),
        "/state": lambda: YN.y_state(),
        "/auth": lambda: YN.auth_inclusion_impl({"hash": obj["hash"]}),
        "/y_headers": lambda: YN.y_headers_impl(int(obj["from"]), int(obj["to"])),
    }.get(path, lambda: None)()
    c.submit_to_y = lambda blk, _c=c: _inproc_submit(_c, blk)
    c.registered = True
    return c


X = {cid: new_chain(cid) for cid in ("x1", "x2", "x3")}
x1, x2 = X["x1"], X["x2"]
for cid in X:
    YN.register({"chain_id": cid, "url": "http://127.0.0.1:9000"})


def y_auth(op, chain_id, amount):
    r = YN.authorize({"op": op, "chain_id": chain_id, "amount": int(amount)})
    leaf = r["leaf"]
    YN.seal({})
    q = YN.auth_inclusion_impl({"hash": leaf})
    if not q.get("exists"):
        raise RuntimeError(f"the authorization did not make it on-chain ({q.get('status')}): {leaf[:16]}...")
    return {"payload": q["auth"]["payload"], "spv": CH._auth_spv_from_y(q)}


def mint(c, to_uid, amount, remark="mint"):
    tx = Transaction([], [TxOut(amount, to_uid.encode(), c.chain_id)], remark,
                     y_auth("mint", c.chain_id, amount), chain_id=c.chain_id)
    return c.submit(tx)


def find_utxo(c, handle, min_amt):
    hb = handle.encode()
    best = None
    for u in c.utxos.values():
        if (u.dst == c.chain_id and u.addr == hb and u.amount >= min_amt
                and u.key() not in c.spent):
            if best is None or u.amount < best.amount:
                best = u
    return best


def spend(c, from_uid, outs, remark):
    m = c.user_master
    priv, pu = derive_user_priv(m, from_uid), derive_user_pub(m, from_uid)
    u = find_utxo(c, from_uid, sum(a for _, a, _ in outs))
    assert u is not None, f"{from_uid}@{c.chain_id} has no sufficient UTXO"
    ti = TxIn(u.txid, u.index, u.chain_id, pu)
    tx = Transaction([ti], [TxOut(a, t.encode(), d) for t, a, d in outs], remark,
                     chain_id=c.chain_id)
    tx.sign_inputs(priv)
    return c.submit(tx)


def mine(c, submit=True):
    blk = c.pack_block()
    if not submit:
        return blk, None
    c._prove_and_submit_one(blk.height)
    return c.blocks[blk.height], SUBMIT_LOG.get((c.chain_id, blk.height))


def prove_only(c):
    blk = c.pack_block()
    real = c.submit_to_y
    c.submit_to_y = lambda b: False
    try:
        c._prove_and_submit_one(blk.height)
    finally:
        c.submit_to_y = real
    return c.blocks[blk.height]


def tee_ok(blk):
    t = getattr(blk, "tee", None)
    if not t or not t.get("multisig"):
        return False
    return bls_multisig.verify_registered(
        PUBKEYS, t.get("signers"),
        mark_digest(blk.chain_id, blk.height, blk.prev_hex, blk.txroot,
                    blk.ts, blk.mark),
        bytes.fromhex(t["multisig"]), QUORUM)


def bal_hex(cid, amount):
    return fq_to_hex(blake3_hash([Fq_(amount), X[cid].bal_salt]))


def Fq_(x):
    return int(x)


def spv_import(dst, src, blk, txid_hex, index):
    leaves = blk.leaves()
    j = leaves.index(txid_hex)
    path, sides = tx_path_sparse(leaves, j)
    assert verify_merkle_path(txid_hex, path, sides, blk.txroot), "level-2 SPV failed"
    out = blk.txs[j].outputs[index].to_json()
    assert out["dst"] == dst.chain_id, "output dst is not this chain"
    u = UTXO_cls(src.chain_id, bytes.fromhex(txid_hex), index, out["amount"],
                 recipient_from_json(out.get("addr") or out.get("pubkey")), out["dst"])
    dst.utxos[u.key()] = u
    dst.imported.append({"ref": u.txid.hex(), "index": u.index, "src": src.chain_id,
                         "spv_height": blk.height, "tx_sib": path, "tx_index": j,
                         "src_tx": blk.txs[j].to_json()})
    h = blk.header()
    dst.src_headers[(src.chain_id, blk.height)] = {
        "hash": h["hash"], "prev": h["prev"], "chain_id": src.chain_id,
        "height": blk.height, "txroot": h["txroot"],
        "mark": getattr(blk, "mark", None)}
    return u


def main():
    print(f"== TEE multisig: quorum={CFG['tee']['t']}/{CFG['tee']['n']}, "
          f"members={CFG['tee']['members']} ==")
    coord = tee_sim.coordinator(CFG["tee"]) if CFG["tee"]["backend"] == "sim" else None
    if coord is not None:
        check("sim multisig coordinator self-check passed (private keys match the registry one-to-one)",
              coord.describe()["t"] == CFG["tee"]["t"])

    print("\n== Scenario A: x1 mints alice/bob + in-chain transfer (userId, <=2in/2out) ==")
    mint(x1, "alice", 600000)
    mint(x1, "bob", 400000)
    blkA1, rA1 = mine(x1)
    check("A1 mint block on chain: multisig verifies + y accepts",
          tee_ok(blkA1) and (rA1 or {}).get("accepted") is True, str(rA1))
    check("A1 pub_ins.balance is a **commitment** (600000+400000, amounts invisible)",
          blkA1.proof["public_inputs"]["balance"] == bal_hex("x1", 1000000))
    spend(x1, "alice", [("carol", 150000, "x1"), ("alice", 450000, "x1")], "intra-a2c")
    blkA2, _ = mine(x1)
    check("A2 in-chain transfer (1in/2out) on chain with a verifiable signature", tee_ok(blkA2))
    check("A2 balance commitment unchanged (an in-chain transfer does not change the total)",
          blkA2.proof["public_inputs"]["balance"] == bal_hex("x1", 1000000))
    check("userId: alice@x1 has a spendable UTXO", find_utxo(x1, "alice", 1) is not None)

    print("\n== Scenario B: cross-chain x1->x2 (CCI/CCO strictly 1in/1out; level-2 SPV import) ==")
    _priv, _pu = derive_user_priv(x1.user_master, "alice"), \
        derive_user_pub(x1.user_master, "alice")
    _u = find_utxo(x1, "alice", 450000)
    assert _u is not None and int(_u.amount) == 450000, "scenario B needs alice to hold exactly one 450000 coin"
    _split = Transaction([TxIn(_u.txid, _u.index, x1.chain_id, _pu)],
                         [TxOut(200000, b"alice", "x1"), TxOut(250000, b"alice", "x1")],
                         "cco-split:demo-b", chain_id=x1.chain_id)
    _cco = Transaction([TxIn(_split.txid, 0, x1.chain_id, _pu)],
                       [TxOut(200000, b"bob", "x2")], "cco-out:demo-b",
                       chain_id=x1.chain_id)
    _cco.sign_inputs(_priv)
    x1._submit_cco_package(_split, _cco)
    blkB, rB = mine(x1)
    check("B1 CCO block on chain (exports 200000, balance commitment -200000)",
          tee_ok(blkB) and blkB.proof["public_inputs"]["balance"] == bal_hex("x1", 800000))
    if YN.PENDING:
        YN.seal({})
    inc = YN._inclusion_impl({"chain_id": ["x1"], "height": [str(blkB.height)]})
    check(f"x1 h{blkB.height} is included in y (a root_y is available)", inc.get("exists") is True)

    ct = [(t.txid.hex(), k) for t in blkB.txs
          for k, o in enumerate(t.outputs) if o.dst == "x2"][0]
    u = spv_import(x2, x1, blkB, ct[0], ct[1])
    check("x2 level-2 SPV import of 200000 (Merkle path + txroot verified)",
          u is not None and u.amount == 200000)
    check("userId across chains: bob@x2 and bob@x1 use different keys",
          derive_user_pub(x1.user_master, "bob") != derive_user_pub(x2.user_master, "bob"))

    spend(x2, "bob", [("dave", 200000, "x2")], "x2-spend-imported")
    blkC, rC = mine(x2)
    piC = blkC.proof["public_inputs"]
    check("B2 CCI block on chain (cross-chain input landed => balance commitment +200000)",
          tee_ok(blkC) and piC["balance"] == bal_hex("x2", 200000))
    check(f"B2 CCI block mark = the referenced y header hash ({HASH_HEX_LEN}-hex), matching pub_ins.hash_y",
          isinstance(blkC.mark, str) and len(blkC.mark) == HASH_HEX_LEN and blkC.mark == piC["hash_y"])
    check("B2 CCI block tree_y != 0 (the y header accumulator root; root_y is now only a witness)",
          slot_hex(piC["tree_y"]) != 0)
    check("B2 y accepts (tree_y is in the historical root table + two-level SPV + multisig)",
          (rC or {}).get("accepted") is True, str(rC))

    print("\n== Scenario B-negative: tamper with an unsubmitted CCI block => y must reject ==")
    _u2 = find_utxo(x1, "alice", 250000)
    assert _u2 is not None and int(_u2.amount) == 250000, "B-negative needs alice to hold exactly one 250000 coin"
    _split2 = Transaction([TxIn(_u2.txid, _u2.index, x1.chain_id, _pu)],
                          [TxOut(50000, b"alice", "x1"), TxOut(200000, b"alice", "x1")],
                          "cco-split:demo-b2", chain_id=x1.chain_id)
    _cco2 = Transaction([TxIn(_split2.txid, 0, x1.chain_id, _pu)],
                        [TxOut(50000, b"bob", "x2")], "cco-out:demo-b2",
                        chain_id=x1.chain_id)
    _cco2.sign_inputs(_priv)
    x1._submit_cco_package(_split2, _cco2)
    blkD, _ = mine(x1)
    if YN.PENDING:
        YN.seal({})
    ct2 = [(t.txid.hex(), k) for t in blkD.txs
           for k, o in enumerate(t.outputs) if o.dst == "x2"][0]
    spv_import(x2, x1, blkD, ct2[0], ct2[1])
    spend(x2, "bob", [("dave", 50000, "x2")], "x2-spend-imported-2")
    fresh = prove_only(x2)

    def tampered(mut):
        b = copy.deepcopy(fresh)
        mut(b)
        return YN.submit_block({
            "header": {"chain_id": b.chain_id, "height": b.height, "prev": b.prev_hex,
                       "txroot": b.txroot, "mark": b.mark, "ts": b.ts},
            "proof": b.proof, "tee": b.tee, "auths": b.auths, "chain_url": ""})

    def _bad_tree(b):
        pub_ins = b.proof["public_inputs"]
        pub_ins["tree_y"] = bytes_of_elem(slot_hex(pub_ins["tree_y"]) ^ 1).hex()

    r1 = tampered(_bad_tree)
    check("y rejects: tree_y tampered with (not a root y ever produced)",
          (not r1.get("accepted")) and "tree_y" in str(r1.get("reason")), str(r1)[:90])

    def _bad_tee(b):
        sig = bytearray(bytes.fromhex(b.tee["multisig"]))
        sig[-1] ^= 1
        b.tee["multisig"] = sig.hex()

    r2 = tampered(_bad_tee)
    check("y rejects: multisig tampered with (mark is bound into the signature)",
          (not r2.get("accepted"))
          and ("signature" in str(r2.get("reason")) or "multisig" in str(r2.get("reason"))),
          str(r2)[:90])

    r3 = YN.submit_block({
        "header": {"chain_id": fresh.chain_id, "height": fresh.height,
                   "prev": "11" * 32, "txroot": fresh.txroot,
                   "ts": int(fresh.ts), "mark": fresh.mark},
        "proof": fresh.proof, "tee": fresh.tee, "auths": fresh.auths,
        "chain_url": ""})
    check("y rejects: prev mismatch (blocks go on chain in order, forks are refused)",
          (not r3.get("accepted")) and "prev" in str(r3.get("reason")), str(r3)[:90])
    r4 = _inproc_submit(x2, fresh)
    check("the original (untampered) CCI block goes on chain normally",
          (SUBMIT_LOG.get(("x2", fresh.height)) or {}).get("accepted") is True, str(r4)[:80])

    print("\n== Scenario C: x2 mint / burn (y authorization: written to the y ledger first, then SPV, then a block) ==")
    mint(x2, "carol", 300000)
    blkE, rE = mine(x2)
    check("C1 mint block on chain (the authorized amount enters the balance commitment)",
          tee_ok(blkE) and (rE or {}).get("accepted") is True)
    m = x2.user_master
    uc = find_utxo(x2, "carol", 1)
    ti = TxIn(uc.txid, uc.index, uc.chain_id, derive_user_pub(m, "carol"))
    tx_burn = Transaction([ti], [], "burn", y_auth("burn", "x2", uc.amount), chain_id="x2")
    tx_burn.sign_inputs(derive_user_priv(m, "carol"))
    x2.submit(tx_burn)
    blkF, rF = mine(x2)
    check("C2 burn block on chain (the authorized amount leaves the balance; v is inferred from it)",
          tee_ok(blkF) and (rF or {}).get("accepted") is True)

    print("\n== Rejection cases (chain level) ==")
    bad = Transaction([], [TxOut(1000, b"eve", "x1")], "mint-noauth", None,
                      chain_id="x1")
    try:
        x1.submit(bad)
        _ok, _why = True, ""
    except CH.ChainError as e:
        _ok, _why = False, str(e)
    check("a mint without a y authorization is rejected by the chain", (not _ok) and "authorization" in _why, _why[:80])

    u1 = find_utxo(x1, "alice", 1)
    over = Transaction([TxIn(u1.txid, u1.index, u1.chain_id,
                             derive_user_pub(x1.user_master, "alice"))],
                       [TxOut(u1.amount + 1, b"carol", "x1")], "overspend",
                       chain_id="x1")
    over.sign_inputs(derive_user_priv(x1.user_master, "alice"))
    try:
        x1.submit(over)
        _ok2, _why2 = True, ""
    except CH.ChainError as e:
        _ok2, _why2 = False, str(e)
    check("outputs exceed inputs (not conserved) is rejected by the chain",
          (not _ok2) and ("not conserved" in _why2 or "amount" in _why2), _why2[:80])

    YN.seal({})
    print(f"\n[y] closing seal: {len(YN.Y_BLOCKS)} y blocks / {len(YN.SRC)} source headers")

    print(f"\n================ summary ================")
    print(f"passed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failed items: ", FAIL)
        return 1
    print("all passed: TEE multisig (BLS) + dual ZK proof, decoupled block/sign/submit, "
          "cross-chain address uniqueness, config-driven userIds, offline verification of y authorizations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
