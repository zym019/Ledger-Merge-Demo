import os
import shutil
import sys
import tempfile

_CHAIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEMO_DIR = os.path.dirname(_CHAIN_DIR)
sys.path.insert(0, _CHAIN_DIR)

os.environ["DEMO_SIM_KEYFILE"] = os.path.join(tempfile.mkdtemp(prefix="poc_sim_"), "sim_key.json")

HERE = _CHAIN_DIR
from zkcore import zk_export as _ZE
if not os.environ.get("ZK_EXE"):
    _exe = _ZE._default_exe()
    if _exe:
        os.environ["ZK_EXE"] = _exe
FULL = bool(os.environ.get("FULL"))
SKIP_A = bool(os.environ.get("SKIP_A"))
os.environ.setdefault("POC_ALLOW_NOPROOF", "1")
os.environ["DEMO_ZKP_BACKEND"] = "binius64" if FULL else "python-noproof"
os.environ.setdefault("POC_ALLOW_SIM", "1")
os.environ["DEMO_TEE_BACKEND"] = "sim"
os.environ["DEMO_PROOF_MODE"] = "zk"

DATA = os.path.join(tempfile.gettempdir(), "demo_test", "cum_tree")
if os.path.isdir(DATA):
    shutil.rmtree(DATA)
os.makedirs(DATA, exist_ok=True)
import json as _json
_iso = _json.load(open(os.path.join(HERE, "..", "config.y.json"), encoding="utf-8"))
_iso["node"]["data_root"] = os.path.join(DATA, "y")
_iso["params"]["tee_enabled"] = False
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
import y_node as YN
import chain as CH
from zkcore import step_xaddr as SXA
from model import Transaction, TxIn, TxOut, blake3_hash

CFG = C.load(os.path.join(HERE, "..", "config.x1.json"))
ACC = CFG["accounts"]
NAMES = list(ACC)

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + str(extra)) if extra else ""))


def new_chain(cid):
    cfg = C.load(os.path.join(HERE, "..", f"config.{cid}.json"))
    c = CH.XChain(cfg, cfg["chain_cfg"], log=lambda *a, **k: None)
    c.y_inproc = lambda path, obj: {
        "/inclusion": lambda: YN._inclusion_impl(
        {"chain_id": [obj["chain_id"]], "height": [str(obj["height"])]}),
        "/auth": lambda: YN.auth_inclusion_impl({"hash": obj["hash"]}),
        "/spv_by_hash": lambda: YN.spv_by_hash_impl(obj.get("hash", "")),
        "/proof_by_hash": lambda: YN.proof_by_hash_impl(obj.get("hash", "")),
        "/y_headers": lambda: YN.y_headers_impl(int(obj["from"]), int(obj["to"])),
    }.get(path, lambda: None)()
    return c


import copy

BASE_CFG = C.load(os.path.join(HERE, "..", "config.x1.json"))
_case_no = [0]


def _reset_y_chain(cid):
    YN.CHAINS.pop(cid, None)
    for _d in (YN.UTXO_ROOT, YN.XOUT_ROOT, YN.XIN_ROOT, YN.AUTH_ROOT, YN.BALANCE, YN.NEXT_IDX):
        _d.pop(cid, None)
    for _k in [k for k in list(YN.SRC) if k[0] == cid]:
        YN.SRC.pop(_k, None)
    YN.PENDING[:] = [e for e in YN.PENDING
                     if str(e.get("chain_id") or e.get("chain") or "") != cid]


def fresh_chain(case):
    _case_no[0] += 1
    cfg = copy.deepcopy(BASE_CFG)
    cid = "x%d" % ((_case_no[0] - 1) % 3 + 1)
    cfg["chain_cfg"]["id"] = cid
    cfg["chain_cfg"]["data_root"] = os.path.join(DATA, f"case{_case_no[0]}_{cid}")
    _reset_y_chain(cid)
    cfg["chain_cfg"].pop("genesis_bal_commit", None)
    c = CH.XChain(cfg, cfg["chain_cfg"], log=lambda *a, **k: None)
    from model import blake3_hash as _ah, fq_to_hex as _f2h
    YN.CFG.setdefault("genesis_bal_commit", {})[cid] = _f2h(
        _ah([int(0), int(c.bal_salt)]))
    c.y_inproc = lambda path, obj: {
        "/inclusion": lambda: YN._inclusion_impl(
            {"chain_id": [obj["chain_id"]], "height": [str(obj["height"])]}),
        "/auth": lambda: YN.auth_inclusion_impl({"hash": obj["hash"]}),
        "/spv_by_hash": lambda: YN.spv_by_hash_impl(obj.get("hash", "")),
        "/proof_by_hash": lambda: YN.proof_by_hash_impl(obj.get("hash", "")),
    }.get(path, lambda: None)()
    YN.register({"chain_id": cid, "url": "http://127.0.0.1:8101"})
    return c


def z0_of(blk):
    return list(blk.proof["z0"])


def z0_le(z0_big, idx=None, newval=None):
    out = []
    for i, h in enumerate(z0_big):
        v = int(h, 16)
        if i == idx:
            v = newval
        out.append(v.to_bytes(32, "little").hex())
    return out


def submit(blk, z0=None):
    body = {"header": {"chain_id": blk.chain_id, "height": blk.height,
                       "prev": blk.prev_hex, "txroot": blk.txroot,
                       "ts": int(blk.ts),
                       "mark": getattr(blk, "mark", None)},
            "proof": blk.proof,
            "chain_url": "http://127.0.0.1:8101"}
    if getattr(blk, "auths", None):
        body["auths"] = blk.auths
    if z0 is not None:
        body["proof"] = dict(body["proof"])
        body["proof"]["snark"] = dict(body["proof"].get("snark") or {})
        body["proof"]["snark"]["z0_hex"] = z0
    return YN.submit_block(body)


def mint(chain_id, name, amount):
    a = ACC[name]
    r = YN.authorize({"op": "mint", "chain_id": chain_id.chain_id,
                      "amount": amount})
    YN.seal({})
    auth = {"payload": r["auth"]["payload"]}
    tx = Transaction([], [TxOut(amount, bytes.fromhex(a["pub"]), chain_id.chain_id)],
                     "mint", auth, chain_id=chain_id.chain_id)
    chain_id.submit(tx)


def spend(chain_id, name, outs, remark):
    a = ACC[name]
    hb = bytes.fromhex(a["pub"])
    tot = sum(o[1] for o in outs)
    _cross = any(d != chain_id.chain_id for _t, _amt, d in outs)
    u = None
    for cand in chain_id.utxos.values():
        if (cand.dst == chain_id.chain_id and cand.addr == hb and cand.amount >= tot
                and cand.key() not in chain_id.spent):
            if _cross and cand.amount != tot:
                continue
            u = cand
            break
    assert u is not None, f"{name}@{chain_id.chain_id} has no UTXO large enough (needs {tot})"
    _outs = list(outs)
    if u.amount > tot and not _cross:
        _outs.append((name, u.amount - tot, chain_id.chain_id))

    def _pub(who):
        a2 = ACC.get(who) if isinstance(who, str) else None
        if a2:
            return bytes.fromhex(a2["pub"])
        return who if isinstance(who, bytes) else str(who).encode()

    assert _pub(_outs[0][0]) != hb, "out[0] must not be the payer itself (shape gate SELF_DECLARE)"
    _pv = a["priv"]
    _pv = int(_pv, 16) if isinstance(_pv, str) else int(_pv)
    ti = TxIn(u.txid, u.index, u.chain_id, hb)
    tx = Transaction([ti], [TxOut(am, _pub(to), dst)
                             for to, am, dst in _outs], remark, chain_id=chain_id.chain_id)
    tx.sign_inputs(_pv)
    chain_id.submit(tx)


def prove_only(chain_id, blk):
    _orig = chain_id.submit_to_y
    chain_id.submit_to_y = lambda _b: True
    try:
        chain_id._prove_and_submit_one(blk.height)
    finally:
        chain_id.submit_to_y = _orig
    assert getattr(blk, "proof", None) is not None, \
        f"{chain_id.chain_id} h{blk.height}: no proof produced (see the chain log above)"
    return blk


def fresh_mint_block(chain_id, amount=100000):
    mint(chain_id, NAMES[0], amount)
    blk = chain_id.pack_block(submit_to_y=False)
    _orig = chain_id.submit_to_y
    chain_id.submit_to_y = lambda _b: True
    try:
        chain_id._prove_and_submit_one(blk.height)
    finally:
        chain_id.submit_to_y = _orig
    if getattr(blk, "proof", None) is None:
        raise RuntimeError(
            f"{chain_id.chain_id} h{blk.height}: no proof produced"
            f"(_prove_and_submit_one returned False; see the log above)")
    return blk



def _rejected_for_cum(_r):
    if _r.get("accepted"):
        return False
    rs = str(_r.get("reason"))
    return any(k in rs for k in ("not continuous", "zero-knowledge proof invalid", "public input"))


if SKIP_A:
    print("== A: skipped (SKIP_A) ==")
else:
    print("== A: y-side cumulative root continuity checks ==")

    _c = fresh_chain("A1")
    blk = fresh_mint_block(_c)
    _r = submit(blk)
    check("A1 a proof carrying the correct z0 (a proper continuation root) is accepted by y", _r.get("accepted") is True, _r)

    _c = fresh_chain("A3")
    blk = fresh_mint_block(_c)
    _z = z0_of(blk)
    _r = submit(blk, z0=z0_le(_z, 0, (int(_z[0], 16) + 1) % (1 << 256)))
    check("A2 a tampered xout cumulative root is rejected by y", _rejected_for_cum(_r), _r)

    _c = fresh_chain("A4")
    blk = fresh_mint_block(_c)
    _z = z0_of(blk)
    _r = submit(blk, z0=z0_le(_z, 1, (int(_z[1], 16) + 1) % (1 << 256)))
    check("A3 a tampered xin cumulative root is rejected by y", _rejected_for_cum(_r), _r)

    _c = fresh_chain("A5")
    blk = fresh_mint_block(_c)
    _z = z0_of(blk)
    _r = submit(blk, z0=z0_le(_z, 2, (int(_z[2], 16) + 1) % (1 << 256)))
    check("A4 a tampered utxo root is still rejected by y (the existing checks are unaffected)", _rejected_for_cum(_r), _r)

    _c = fresh_chain("A2")
    blk = fresh_mint_block(_c)
    _z = z0_of(blk)
    _r = submit(blk, z0=z0_le(_z, SXA.STATE_NAMES.index("chain_id"),
                              (int(_z[SXA.STATE_NAMES.index("chain_id")], 16) + 1) % (1 << 256)))
    check("A5 a tampered chain public input is still rejected by y (anchoring is unaffected)", _rejected_for_cum(_r), _r)

    _c = fresh_chain("A6")
    blk = fresh_mint_block(_c)
    _z = z0_of(blk)
    _r = submit(blk, z0=z0_le(_z, 3, (int(_z[3], 16) + 1) % (1 << 256)))
    check("A6 a tampered cumulative balance is rejected by y (new in 5c'')", _rejected_for_cum(_r), _r)

    _c = fresh_chain("A7")
    blk = fresh_mint_block(_c)
    _z = z0_of(blk)
    _r = submit(blk, z0=z0_le(_z, 10, (int(_z[10], 16) + 1) % (1 << 256)))
    check("A7 a tampered UTXO slot counter is rejected by y (new in 5c'', blocks double spends)", _rejected_for_cum(_r), _r)

    _c = fresh_chain("A8")
    blk = fresh_mint_block(_c)
    _z = z0_of(blk)
    _itc = SXA.STATE_NAMES.index("tx_count")
    _r = submit(blk, z0=z0_le(_z, _itc, (int(_z[_itc], 16) + 1) % (1 << 256)))
    _rs8 = str(_r.get("reason") or "")
    _ok8 = (not _r.get("accepted")) and ("tx_count" in _rs8 or "proof invalid" in _rs8)
    check("A8 a tampered initial tx counter is rejected by y (5c-0b, the only line of defence)", _ok8, _r)

if FULL:
    print("\n== B: real binius64 (chained cumulative continuation + rebase attack) ==")
    xb = fresh_chain("B")
    mint(xb, NAMES[0], 200000)
    blk0 = prove_only(xb, xb.pack_block(submit_to_y=False))
    _r0 = submit(blk0)
    check("B0 b0 (mint) is accepted by y", _r0.get("accepted") is True, _r0)
    spend(xb, NAMES[0], [(NAMES[1], 150000, xb.chain_id)], "pre-cco")
    blk_sp = prove_only(xb, xb.pack_block(submit_to_y=False))
    _rsp = submit(blk_sp)
    check("B0b b0b (an in-chain split that prepares an exact 50000 UTXO for the CCO) is accepted by y",
          _rsp.get("accepted") is True, _rsp)
    _xo_b0 = blk0.proof["public_inputs"]["xout_root"]
    _xo_sp = blk_sp.proof["public_inputs"]["xout_root"]
    check("B0c b0b adds no uniqueness key => the merged tree root carries over from b0 unchanged (single tree)",
          int(_xo_sp, 16) == int(_xo_b0, 16),
          f"b0={_xo_b0[:12]}… b0b={_xo_sp[:12]}…")
    spend(xb, NAMES[0], [(NAMES[1], 50000, "x2")], "cco")
    blk1 = prove_only(xb, xb.pack_block(submit_to_y=False))
    _r = submit(blk1)
    check("B1 b1 (with the CCO) is accepted by y", _r.get("accepted") is True, _r)
    _xo_b1 = blk1.proof["public_inputs"]["xout_root"]
    check("B2 the xout end-state root of b1 is no longer empty (the accumulator took effect)", int(_xo_b1, 16) != 0,
          f"xout_root={_xo_b1[:16]}…")
    check("B3 b1 z0 carries over the b0b end-state root (single tree: non-empty, includes the mint auth key)",
          int(z0_of(blk1)[0], 16) == int(_xo_sp, 16))
    _bal0 = blake3_hash([int(0), xb.bal_salt])
    from model import slot_hex
    check("B3b b0 z0.balance == H(0, salt) (the first block starts from a zero balance)",
          slot_hex(z0_of(blk0)[SXA.STATE_NAMES.index("balance")]) == int(_bal0))
    check("B3c b0 z0.next_idx == 0 (the expected initial state for the first block)",
          int(z0_of(blk0)[SXA.STATE_NAMES.index("next_idx")], 16) == 0)

    spend(xb, NAMES[1], [(b"cum-intra", 30000, xb.chain_id)], "intra")
    blk2 = prove_only(xb, xb.pack_block(submit_to_y=False))
    check("B4 b2 z0.xout_root == the end-state root of b1 (chained continuation)",
          int(z0_of(blk2)[0], 16) == int(_xo_b1, 16),
          f"z0={z0_of(blk2)[0][:16]}… vs prev={_xo_b1[:16]}…")
    _r2 = submit(blk2)
    check("B5 b2 (continuing from the b1 end-state root) is accepted by y", _r2.get("accepted") is True, _r2)

    _pi1 = blk1.proof["public_inputs"]
    check("B7 b2 z0.balance == the b1 end state (carried over by 5c'', not hard-coded)",
          int(z0_of(blk2)[SXA.STATE_NAMES.index("balance")], 16)
          == int(_pi1["balance"], 16),
          f"z0={z0_of(blk2)[3][:12]}… vs b1 zn={_pi1['balance'][:12]}…")
    check("B8 b2 z0.next_idx == the b1 end state (carried over by 5c'', not hard-coded)",
          int(z0_of(blk2)[SXA.STATE_NAMES.index("next_idx")], 16)
          == int(_pi1["next_idx"], 16),
          f"z0={z0_of(blk2)[10][:12]}… vs b1 zn={_pi1['next_idx'][:12]}…")

    _orig_uniq = CH.XChain._uniq_tree

    def _bad_tree(self):
        _lv = dict(_orig_uniq(self).get("leaves") or {})
        _cap = 1 << SXA.KDEPTH
        _slot = next(i for i in range(_cap - 1, -1, -1) if i not in _lv)
        _lv[_slot] = 0xABCDEF
        return SXA.build_tree_sparse(_lv, SXA.KDEPTH)

    CH.XChain._uniq_tree = _bad_tree
    spend(xb, NAMES[1], [(b"cum-rebase", 10000, xb.chain_id)], "rebase")
    blk3 = prove_only(xb, xb.pack_block(submit_to_y=False))
    CH.XChain._uniq_tree = _orig_uniq
    _r3 = submit(blk3)
    check("B6 a block that rebases the xout cumulative root is rejected by y (continuity; the SNARK is still valid here, "
          "only cumulative-root continuity can catch it)", not _r3.get("accepted")
          and "cross-chain output key root is not continuous" in str(_r3.get("reason")), _r3)
else:
    print("\n(skipping B: real binius64 is slow, set FULL=1 to enable)")

print("\n================ summary ================")
print(f"passed {len(PASS)} / failed {len(FAIL)}")
if FAIL:
    for f in FAIL:
        print("  -", f)
    sys.exit(1)
print("cumulative root verification passed.")
