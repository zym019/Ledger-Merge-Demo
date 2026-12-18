#!/usr/bin/env python3
import os
import json
import sys
import time
import urllib.error
import urllib.request

_DEMO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_DEMO_ROOT, "chain"))
import config as C
import identity_bls as IB
import model

X1 = "http://127.0.0.1:8401"
CFG = os.path.join(_DEMO_ROOT, "config.x1.json")
FAIL = []

REPLAY_CODES = {"TICKET_REPLAY", "DECL_REPLAY"}
IDENTITY_CODES = {"DECL_IDENTITY", "DECL_QUOTE", "TX_INVALID"}
EXPIRED_CODES = {"DECL_KEY_EXPIRED", "TX_INVALID"}


def call(base, path, method="GET", body=None, timeout=120):
    data = json.dumps(body).encode() if body is not None else None
    hdr = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(base + path, data=data, headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, timeout=(timeout if str(method).upper() == "POST" else min(timeout, 20))) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read() or b"{}"
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw.decode("utf-8", "replace")[:300]}
    except Exception as e:
        return 0, {"error": f"{type(e).__name__}: {e}"}


def check(cond, what, detail=None):
    if cond:
        print(f"  ✓ {what}")
    else:
        print(f"  ✗ {what}" + (f"  —— {detail}" if detail is not None else ""))
        FAIL.append(what)


def wait_for(fn, want, timeout=90, interval=2, what=""):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        last = fn()
        if want(last):
            return last, True
        time.sleep(interval)
    print(f"    (timed out after {timeout}s: {what}, last={last})")
    return last, False


def spendable_max(who):
    _, u = call(X1, "/utxos")
    amts = [x.get("amount") or 0 for x in (u.get("utxos") or [])
            if x.get("addr") == who and x.get("chain_id") == "x1"]
    return max(amts) if amts else 0


def bal_of(who):
    _, a = call(X1, "/accounts")
    lst = a.get("accounts") or []
    return next((x.get("balance") for x in lst if x.get("account") == who), 0) or 0


def main():
    cfg = C.load(CFG)
    master = int(cfg["bls_master"])
    py_pub = cfg["bls_pub"]

    print("== 0. baseline ==")
    _, s0 = call(X1, "/state")
    if s0.get("pending"):
        print(f"    ({len(s0['pending'])} unsettled block(s) in the pool, waiting first)")
        s0, _ = wait_for(lambda: call(X1, "/state")[1],
                         lambda r: not r.get("pending"), 150, 3, "pool settled")
    alice0, bob0 = bal_of("alice"), bal_of("bob")
    print(f"    alice={alice0} bob={bob0} height={s0.get('height')}")
    if True:
        print("    (mint a clean 1000 to alice first)")
        st, az = call(X1, "/authorize", "POST",
                      {"chain_id": "x1", "op": "mint", "amount": 1000})
        if st != 200:
            print(f"  ✗ authorization failed {st} {az}")
            return 1
        st, q = call(X1, f"/auth?hash={az['leaf']}")
        wait_for(lambda: call(X1, f"/auth?hash={az['leaf']}")[1],
                 lambda r: bool(r.get("exists")), 60, 1.5, "authorization on chain")
        st, sub = call(X1, "/submit", "POST",
                       {"signer": "alice", "remark": "mint-offline",
                        "auth": az, "outs": [{"amount": 1000, "to": "alice", "dst": "x1"}]})
        check(st == 200, f"mint accepted into the pool ({st})", sub)
        call(X1, "/mine", "POST", {})
        alice0 = bal_of("alice")
        wait_for(lambda: call(X1, "/state")[1],
                 lambda r: not r.get("pending"), 90, 2, "pool settled after mint")
        bob0 = bal_of("bob")

    print("\n== 1. B issues the number and quote (Go signs σ_B) ==")
    cap = int((cfg.get("params") or {}).get("offline_max_amount") or 200)
    AMT = min(300, cap) if cap > 0 else 300
    st, q = call(X1, "/quote", "POST", {"to": "bob", "amount": AMT, "remark": "off-decl"})
    check(st == 200 and q.get("ok"), f"/quote succeeded ({st})", q)
    nonce = q["nonce"]
    bid = q["b_id"]
    bts = int(q["bts"])
    print(f"    b_id={bid} nonce={nonce[:16]}…")

    print("\n== 2. A signs σ_A with the offline key (the node takes no part) ==")
    from_id = "alice-" + IB.default_key_expiry(int(cfg["params"].get("offline_key_days", 365)))
    d_alice = IB.identity_priv(master, from_id)
    to_b = model.recipient_from_json("bob")
    payload = model.quote_payload("x1", to_b, AMT, bytes.fromhex(nonce), bts, "off-decl")
    qd = __import__("hashlib").sha256(payload).digest()
    decl_payload = model.declaration_payload_v2("x1", qd)
    sig_a = IB.sign_with_identity_priv(d_alice, decl_payload)
    print(f"    from_id={from_id}  σ_A={sig_a.hex()[:24]}…")
    check(IB.verify(bytes.fromhex(py_pub), from_id, decl_payload, sig_a),
          "sigma_A verifies under the public parameters (B needs no private key)")

    ticket = {"addr": "bob", "amount": AMT, "nonce": nonce, "bts": bts,
              "b_ts": bts, "remark": "off-decl", "offline": True,
              "from_id": from_id, "b_id": bid, "b_sig": q["b_sig"],
              "signature": sig_a.hex(), "ts": int(time.time() * 1000)}

    print("\n== 3. redemption (B submits, A is offline) ==")
    st, r = call(X1, "/transfer", "POST", {"decls": [ticket]})
    check(st == 200 and r.get("ok"), f"/transfer decls accepted into the pool ({st})", r)
    print(f"    txid={str(r.get('txid'))[:16]}… shape={r.get('shape')}")
    call(X1, "/mine", "POST", {})
    b1 = bal_of("bob")
    check(b1 == bob0 + AMT, f"bob balance +{AMT} ({bob0} -> {b1})")

    print("\n== 4. redeeming the same ticket again ⇒ must be refused ==")
    st, r2 = call(X1, "/transfer", "POST", {"decls": [ticket]})
    check(st in (400, 403, 409) and r2.get("code") in REPLAY_CODES,
          f"a repeated redemption was rejected ({st} {r2.get('code')})", r2)

    print("\n== 5. changing the payee to carol ⇒ must be refused ==")
    forged = dict(ticket)
    forged["addr"] = "carol"
    forged["nonce"] = model.ticket_nonce(987654321, bts + 1).hex()
    st, r3 = call(X1, "/transfer", "POST", {"decls": [forged]})
    bad = st in (400, 403, 409) and r3.get("code") in IDENTITY_CODES
    print(f"    → {st} {r3.get('code')}:{str(r3.get('error'))[:70]}")
    check(bad, f"a ticket with a changed payee was rejected ({st})", r3)

    print("\n== 6. increasing the amount ⇒ must be refused ==")
    forged2 = dict(ticket)
    forged2["amount"] = AMT + 100
    forged2["nonce"] = model.ticket_nonce(111222333, bts + 2).hex()
    st, r4 = call(X1, "/transfer", "POST", {"decls": [forged2]})
    print(f"    → {st} {r4.get('code')}:{str(r4.get('error'))[:70]}")
    check(st in (400, 403, 409) and r4.get("code") in (
              IDENTITY_CODES | {"DECL_AMOUNT_CAP"}),
          f"a ticket with a changed amount was rejected ({st} {r4.get('code')})", r4)

    print("\n== 7. expired ticket (b_id date has passed) ⇒ must be refused ==")
    old_from = "alice-20200101"
    d_old = IB.identity_priv(master, old_from)
    old_bid = "bob-20200101"
    old_nonce = model.ticket_nonce(555666777, bts + 3)
    old_payload = model.quote_payload("x1", to_b, AMT, old_nonce, bts + 3, "off-decl")
    old_bsig = IB.sign(master, old_bid, old_payload)
    old_qd = __import__("hashlib").sha256(old_payload).digest()
    old_asig = IB.sign_with_identity_priv(
        d_old, model.declaration_payload_v2("x1", old_qd))
    old_ticket = {"addr": "bob", "amount": AMT, "nonce": old_nonce.hex(),
                  "bts": bts + 3, "b_ts": bts + 3, "remark": "off-decl",
                  "offline": True, "from_id": old_from, "b_id": old_bid,
                  "b_sig": old_bsig.hex(), "signature": old_asig.hex(),
                  "ts": int(time.time() * 1000)}
    st, r5 = call(X1, "/transfer", "POST", {"decls": [old_ticket]})
    print(f"    → {st} {r5.get('code')}:{str(r5.get('error'))[:80]}")
    check(st in (400, 403, 409) and r5.get("code") in EXPIRED_CODES,
          f"an expired ticket was rejected ({st} {r5.get('code')})", r5)

    print("\n" + "=" * 56)
    if FAIL:
        print(f"✗ {len(FAIL)} failed:")
        for f in FAIL:
            print("   -", f)
        return 1
    print("✓ all passed (quote → offline sign → redeem → replay/tamper/expiry protection)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
