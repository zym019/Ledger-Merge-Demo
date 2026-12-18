import hashlib
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
ROOT = os.path.dirname(CHAIN_DIR)
sys.path.insert(0, CHAIN_DIR)

import config as C
import identity_bls as IB
from chain import (ChainError, XChain, offline_addr_of,
                   parse_offline_addr)
from model import (Transaction, TxIn, TxOut, permit_payload,
                   recipient_from_json, recipient_to_json)
from model import quote_payload, declaration_payload_v2

P1 = b"bob~20270204~90"
P2 = b"bob~20270505~90"
CAROL = b"carol"
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def make_chain(tmp, **params):
    os.makedirs(tmp, exist_ok=True)
    with open(os.path.join(ROOT, "config.x1.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["node"].update({"id": "x1", "port": 0, "host": "127.0.0.1",
                        "bind_host": "127.0.0.1",
                        "data_root": os.path.join(tmp, "data", "x1")})
    cfg["storage"]["root"] = os.path.join(tmp, "data")
    cfg["params"]["proof_mode"] = "zk"
    cfg["params"].update({"offline_max_amount": 0, "offline_min_balance": 0,
                          "offline_daily_limit": 0, "offline_accounts": {}})
    cfg["params"].update(params)
    cfg.pop("genesis_bal_commit", None)
    path = os.path.join(tmp, "config.test.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    cc = C.load(path)
    c = XChain(cc, cc["chain_cfg"], log=lambda *_a: None)
    c._t0_ms = c.now_ms()
    return c


def seed(chain, pairs):
    txs = []
    for pub, amount in pairs:
        auth = {"payload": {"op": "mint", "chain_id": chain.chain_id,
                            "amount": int(amount), "expiry_height": 80_000,
                            "nonce": os.urandom(8).hex()}}
        tx = Transaction([], [TxOut(int(amount), bytes(pub), chain.chain_id)],
                         "seed", auth, chain_id=chain.chain_id,
                         ts=int(time.time() * 1000))
        tx.is_mint = True
        txs.append(tx)
    with chain._lock:
        return chain._pack_block(txs, None)


def utxos_of(chain, pub):
    return sorted((u for u in chain.utxos.values()
                   if bytes(u.addr) == bytes(pub)),
                  key=lambda u: (int(u.amount), u.txid.hex()))


def bal(chain, pub):
    return sum(int(u.amount) for u in utxos_of(chain, pub))


def user_sign(chain, addr, payload_hex):
    d = IB.identity_priv(int(chain.bls_master), recipient_to_json(bytes(addr)))
    return IB.sign_with_identity_priv(d, bytes.fromhex(payload_hex))


def build_and_sign(chain, handle=P1, to_addr=None, signer=None):
    r = chain.build_offline_renew(handle, to_addr=to_addr)
    sig = user_sign(chain, signer or handle, r["payload"])
    return r, sig


def expect(fn, codes, name):
    if isinstance(codes, str):
        codes = (codes,)
    try:
        fn()
        check(name, False, "* it was accepted anyway")
    except ChainError as e:
        check(name, e.code in codes, f"{e.code}: {str(e)[:70]}")


def expect_build_bad(chain, to_addr, name):
    try:
        r = chain.build_offline_renew(P1, to_addr=to_addr)
        check(name, False, "* it issued the ticket anyway: %s" % str(r.get("tx"))[:60])
    except ChainError as e:
        check(name, "is not a valid next period" in str(e), str(e)[:80])


def main():
    root = tempfile.mkdtemp(prefix="offrenew_")
    print("renewal = address change / old signatures stay spendable at the next-period address")
    try:
        print("\nA a single 1in/1out completes the renewal")
        c = make_chain(os.path.join(root, "a"))
        seed(c, [(P1, 500), (CAROL, 10)])
        r, sig = build_and_sign(c)
        check("A1 the next-period address is derived deterministically (E+N, same userId/N)",
              r["to"] == recipient_to_json(P2), r["to"])
        check("A2 the pending tx: 1in/1out, in[0].auth=bls, permit null",
              r["shape"] == "1in/1out"
              and r["tx"]["in"][0].get("auth") == "bls"
              and r["tx"]["in"][0].get("permit") is None, str(r["tx"]["in"][0])[:120])
        check("A3 the user applies online: the build stage never signs on their behalf",
              not r["tx"]["in"][0].get("permit") and len(r["payload"]) == 128)
        _tx0 = Transaction.from_json(r["tx"])
        check("A4 auth is not part of the txid (unchanged across a to_json/from_json round trip)",
              _tx0.txid == Transaction.from_json(_tx0.to_json()).txid
              and getattr(_tx0.inputs[0], "auth", None) == "bls")
        res = c.submit_offline_renew(r["tx"], sig.hex())
        check("A5 the user BLS signature is accepted (the chain verifies with bls_pub only)",
              res["ok"] and res["shape"] == "1in/1out", str(res.get("shape")))
        c.pack_block()
        check("A6 * the old-address UTXO is gone and the new address holds the whole balance (an address change, not a transfer)",
              not utxos_of(c, P1) and bal(c, P2) == 500,
              f"P1={bal(c, P1)} P2={bal(c, P2)}")
        check("A7 no change or third-party output is created",
              not utxos_of(c, CAROL) or bal(c, CAROL) == 10)
        c_r = make_chain(os.path.join(root, "a"))
        check("A8 * replaying the block history: the renewal still holds (only the header ts is used, never the local clock)",
              not utxos_of(c_r, P1) and bal(c_r, P2) == 500,
              f"P1={bal(c_r, P1)} P2={bal(c_r, P2)}")

        print("\nB signature and target-address rules")
        c1 = make_chain(os.path.join(root, "b0"))
        seed(c1, [(P1, 500)])
        r1, sig1 = build_and_sign(c1)
        _bad_d = IB.identity_priv(int(c1.bls_master), recipient_to_json(CAROL))
        _bad_sig = IB.sign_with_identity_priv(_bad_d, bytes.fromhex(r1["payload"]))
        expect(lambda: c1.submit_offline_renew(r1["tx"], _bad_sig.hex()),
               "BAD_SIGNATURE", "B1 signing with someone else's d(id) => BAD_SIGNATURE")
        expect(lambda: c1.submit_offline_renew(r1["tx"], "00" * 48),
               "BAD_SIGNATURE", "B2 a forged signature => BAD_SIGNATURE")

        for _to, _tag in (
                ("bob~20270201~90", "falling back to an earlier period"),
                (recipient_to_json(P1), "the same period (address unchanged)"),
                ("alice~20270505~90", "a different userId"),
                ("bob~20270505~30", "N tampered with"),
                ("bob~20270506~90", "a date that is not a whole period"),
                ("carol", "the target is not an offline address"),
                ("bob~20270804~90", "skipping two periods but off by one day (not a whole period)")):
            ck = make_chain(os.path.join(root, "b_" + str(abs(hash(_to)) % 99999)))
            seed(ck, [(P1, 500)])
            expect_build_bad(ck, _to, "B3 rejects '%s'" % _tag)

        c2 = make_chain(os.path.join(root, "b_jump"))
        seed(c2, [(P1, 500)])
        _p = parse_offline_addr(recipient_to_json(P1))
        _ymd = time.strftime("%Y%m%d", time.gmtime(
            (_p["expiry_ms"] + 2 * _p["n_ms"]) / 1000 - 86400))
        _jump = offline_addr_of(_p["main"], _ymd, _p["n_days"])
        _r2, _s2 = build_and_sign(c2, to_addr=_jump)
        try:
            c2.submit_offline_renew(_r2["tx"], _s2.hex())
            c2.pack_block()
            check("B4 jumping whole periods to a later date => allowed (an arbitrary date is still refused)",
                  bal(c2, recipient_from_json(_jump)) == 500)
        except ChainError as e:
            check("B4 jumping whole periods to a later date => allowed (an arbitrary date is still refused)", False,
                  f"{e.code}: {e}")

        c3 = make_chain(os.path.join(root, "b_misuse"))
        seed(c3, [(P1, 500), (CAROL, 10)])
        _u = utxos_of(c3, P1)[0]
        _ti = TxIn(_u.txid, _u.index, c3.chain_id, _u.addr, auth="bls")
        _t = Transaction([_ti], [TxOut(500, CAROL, c3.chain_id)], "steal",
                         None, chain_id=c3.chain_id, ts=int(time.time() * 1000))
        _d = IB.identity_priv(int(c3.bls_master), recipient_to_json(P1))
        _ti.sign_full_bls(_d, _t)
        expect(lambda: c3.submit(_t), ("OFFLINE_RENEW_BAD", "BAD_AUTH_KIND"),
               "B5 BLS cannot be used for an ordinary transfer (only the renewal shape)")
        _u2 = utxos_of(c3, CAROL)[0]
        _ti2 = TxIn(_u2.txid, _u2.index, c3.chain_id, _u2.addr, auth="bls")
        _t2 = Transaction([_ti2], [TxOut(10, P1, c3.chain_id)], "steal2",
                          None, chain_id=c3.chain_id, ts=int(time.time() * 1000))
        _d2 = IB.identity_priv(int(c3.bls_master), recipient_to_json(CAROL))
        _ti2.sign_full_bls(_d2, _t2)
        expect(lambda: c3.submit(_t2), "BAD_AUTH_KIND",
               "B6 BLS cannot be used on a non-offline-pool address")

        print("\nC the time boundary: no renewal past sweep")
        c4 = make_chain(os.path.join(root, "c"))
        seed(c4, [(P1, 500)])
        _r4, _s4 = build_and_sign(c4)
        _reg = c4.offline_rule(recipient_to_json(P1))
        c4._fake_now_ms = int(_reg["sweep_ms"]) + 2000
        _e4 = None
        try:
            c4.submit_offline_renew(_r4["tx"], _s4.hex())
        except ChainError as e:
            _e4 = e.code
        check("C1a the submit stage ignores the time window (it may enter the pool; block time decides)", _e4 is None,
              "err=%s" % _e4)
        expect(lambda: c4.pack_block(), ("RENEW_BAD", "OFFLINE_RENEW_BAD"),
               "C1b producing a block after sweep => ledger execution rejects it (RENEW_BAD)")
        _tx4 = Transaction.from_json(_r4["tx"])
        _tx4.inputs[0].permit = _s4
        check("C2 _execute uses block time (deterministic replay)",
              not c4._offline_acct_renew_ok(
                  _tx4, recipient_to_json(P1),
                  now_ms=int(_reg["sweep_ms"]) * 1000 + 1)
              and c4._offline_acct_renew_ok(
                  _tx4, recipient_to_json(P1),
                  now_ms=c4._t0_ms))

        print("\nD * after renewal, signatures made with the old address still spend from the next-period address within b_ts+N")
        c5 = make_chain(os.path.join(root, "d"))
        seed(c5, [(P1, 500), (CAROL, 10)])
        _uold = utxos_of(c5, P1)[0]
        _ticket = c5._decl_item(_uold, CAROL, 100, 0, offline=True)
        check("D1 the ticket was signed **before** the renewal with the current-period address (from_id = P1)",
              _ticket.get("from_id") == recipient_to_json(P1),
              str(_ticket.get("from_id")))
        _r5, _s5 = build_and_sign(c5)
        c5.submit_offline_renew(_r5["tx"], _s5.hex())
        c5.pack_block()
        check("D2 the renewal is done: the money sits at the new-period address P2", bal(c5, P2) == 500)
        try:
            c5.submit(c5._decl_tx([_ticket], "late"))
            c5.pack_block()
            check("D3 * the old ticket still redeems after renewal (drawn from P2, lineage carried over)", True)
            check("D4 conservation after redemption: P2 -100, carol +100",
                  bal(c5, P2) == 400 and bal(c5, CAROL) == 110,
                  f"P2={bal(c5, P2)} carol={bal(c5, CAROL)}")
        except ChainError as e:
            check("D3 * the old ticket still redeems after renewal (drawn from P2, lineage carried over)", False,
                  f"{e.code}: {e}")
            check("D4 conservation after redemption: P2 -100, carol +100", False, "D3 did not pass")

        c6 = make_chain(os.path.join(root, "d2"))
        seed(c6, [(P1, 500), (CAROL, 10)])
        _u6 = utxos_of(c6, P1)[0]
        _t6 = c6._decl_item(_u6, CAROL, 100, 0, offline=True)
        _t6["from_id"] = recipient_to_json(P2)
        _q = quote_payload(c6.chain_id, CAROL, _t6["amount"],
                           bytes.fromhex(_t6["nonce"]), _t6["b_ts"],
                           _t6.get("remark") or "")
        _pl = declaration_payload_v2(c6.chain_id, hashlib.sha256(_q).digest())
        _t6["signature"] = bytes(IB.sign(
            int(c6.bls_master), recipient_to_json(P2), _pl))
        expect(lambda: c6.submit(c6._decl_tx([_t6], "t")),
               ("NO_UTXO", "DECL_IDENTITY"),
               "D5 the converse does not hold: the next-period key cannot touch this period balance")

        print("\nE the user applies online: the node never runs it automatically")
        c7 = make_chain(os.path.join(root, "e"))
        seed(c7, [(P1, 500)])
        c7.pack_block()
        check("E1 without an application nothing renews (P1 keeps the balance, P2 stays empty)",
              bal(c7, P1) == 500 and bal(c7, P2) == 0)

        print("\nF the two-stage /offline/renew entry point")
        _xn = os.path.join(root, "xnode")
        os.makedirs(_xn, exist_ok=True)
        with open(os.path.join(ROOT, "config.x1.json"), encoding="utf-8") as f:
            _xcfg = json.load(f)
        _xcfg["node"].update({"id": "x1", "port": 0, "host": "127.0.0.1",
                              "bind_host": "127.0.0.1",
                              "data_root": os.path.join(_xn, "data", "x1")})
        _xcfg["storage"]["root"] = os.path.join(_xn, "data")
        _xcfg["params"]["proof_mode"] = "zk"
        _xcfg.pop("genesis_bal_commit", None)
        _xcp = os.path.join(_xn, "config.json")
        with open(_xcp, "w", encoding="utf-8") as f:
            json.dump(_xcfg, f, ensure_ascii=False, indent=2)
        os.environ["DEMO_CONFIG"] = _xcp
        os.environ["DEMO_PROOF_MODE"] = "zk"
        import x_node
        check("F1 the route is registered (with the /v1 prefix)",
              ("POST", "/offline/renew") in x_node.ROUTES
              and ("POST", "/v1/offline/renew") in x_node.ROUTES)
        _saved = x_node.CHAIN
        x_node.CHAIN = c_r
        try:
            _r = x_node.api_offline_renew({"account": recipient_to_json(P2)})
            check("F2 step 1: it returns the pending tx + payload and never signs for the user",
                  bool(_r.get("ok"))
                  and _r["tx"]["in"][0].get("permit") is None
                  and len(_r.get("payload") or "") == 128)
            _sg = user_sign(c_r, P2, _r["payload"])
            _r2 = x_node.api_offline_renew(
                {"tx": _r["tx"], "signature": _sg.hex()})
            check("F3 step 2: the user BLS signature is submitted successfully",
                  bool(_r2.get("ok")) and bool(_r2.get("txid")),
                  str(_r2.get("shape")))
        finally:
            x_node.CHAIN = _saved
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print("\npassed %d / failed %d" % (len(PASS), len(FAIL)))
    if FAIL:
        for f in FAIL:
            print("  FAIL: " + f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
