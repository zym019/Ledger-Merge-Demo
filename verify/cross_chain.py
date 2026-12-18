#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

GUI = "http://127.0.0.1:8400"
X1 = "http://127.0.0.1:8401"
X2 = "http://127.0.0.1:8402"

FAIL = []


def call(base, path, method="GET", body=None, timeout=120):
    data = json.dumps(body).encode() if body is not None else None
    hdr = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(base + path, data=data, headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, timeout=(timeout if str(method).upper() == "POST" else min(timeout, 20))) as r:
            raw = r.read() or b"{}"
            return r.status, json.loads(raw)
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


def wait_for(fn, want, timeout=90, interval=1.5, what=""):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        last = fn()
        if want(last):
            return last, True
        time.sleep(interval)
    print(f"    (wait timed out after {timeout}s: {what}, last value={last})")
    return last, False


def main():
    print("== 0. baseline ==")
    _, s1 = call(X1, "/state")
    _, s2 = call(X2, "/state")
    h1, h2 = s1.get("height"), s2.get("height")
    print(f"    x1 height={h1} utxo={s1.get('utxo_count')}  |  "
          f"x2 height={h2} utxo={s2.get('utxo_count')}")
    _, u2 = call(X2, "/utxos")
    bob2_before = sum(u["amount"] for u in u2.get("utxos", []) if u["addr"] == "bob")
    _, a2 = call(X2, "/accounts")
    carol_before = next((a.get("balance") for a in (a2.get("accounts") or [])
                         if a.get("account") == "carol"), 0)
    print(f"    x2 bob current balance = {bob2_before}, carol = {carol_before}")

    print("\n== 1. y issues a mint authorization → x1 produces a block ==")
    st, az = call(X1, "/authorize", "POST",
                  {"chain_id": "x1", "op": "mint", "amount": 1000})
    if st != 200 or not az.get("leaf"):
        print(f"  ✗ authorization failed: {st} {az}")
        return 1
    leaf = az["leaf"]
    print(f"    authorization leaf {leaf[:16]}…")
    call(X1, "/mine", "POST", {})
    _, q = call(X1, f"/auth?hash={leaf}")
    okq, _ = wait_for(lambda: call(X1, f"/auth?hash={leaf}")[1],
                      lambda r: bool(r.get("exists")), 60, 1.5, "authorization on chain")
    print(f"    authorization on chain: {okq.get('exists')}")

    st, sub = call(X1, "/submit", "POST",
                   {"signer": "alice", "remark": "mint-test", "auth": az,
                    "outs": [{"amount": 1000, "to": "alice", "dst": "x1"}]})
    check(st == 200, f"mint accepted into the pool ({st})", sub)
    call(X1, "/mine", "POST", {})
    _, s1b = call(X1, "/state")
    check(s1b.get("total_supply") == s1.get("total_supply", 0) + 1000,
          "total supply +1000", (s1.get("total_supply"), s1b.get("total_supply")))
    H_MINT = s1b.get("height", 0) - 1
    got, okw = wait_for(lambda: call(X1, "/state")[1],
                        lambda r: (r.get("submitted_height") or 0) >= H_MINT,
                        90, 2, "mint block accepted by y")
    check(okw, f"h{H_MINT} on x1 was accepted by y (submitted={got.get('submitted_height')})")

    print("\n== 2. x1 exports 400 to bob on x2 (pair mode) ==")
    st, cco = call(X1, "/cco", "POST",
                   {"account": "alice", "amount": 400, "dst": "x2", "to": "bob"})
    check(st == 200 and cco.get("ok"), f"/cco succeeded ({st})", cco)
    check(cco.get("mode") == "pair", "uses pair mode (split the spare amount, then export)", cco.get("mode"))
    cco_txid = cco.get("txid") or ""
    print(f"    cco txid={cco_txid[:16]}… amount={cco.get('amount')} "
          f"change={cco.get('change')}")
    call(X1, "/mine", "POST", {})
    H_CCO = (call(X1, "/state")[1].get("height") or 1) - 1
    got, okw = wait_for(lambda: call(X1, "/state")[1],
                        lambda r: (r.get("submitted_height") or 0) >= H_CCO,
                        90, 2, "CCO block accepted by y")
    check(okw, f"h{H_CCO} on x1 was accepted by y")

    print("\n== 3. wait for the push + x2 import ==")

    def bob_now():
        _, u = call(X2, "/utxos")
        return sum(x["amount"] for x in u.get("utxos", []) if x["addr"] == "bob")

    b, arrived = wait_for(bob_now, lambda v: v >= bob2_before + 400,
                          120, 3, "x2 received 400")
    check(arrived, f"bob balance on x2 +400 ({bob2_before} -> {b})")

    _, imp = call(X2, "/ref")
    names = imp.get("ref") or []
    mine = [n for n in names if n.startswith("imp_x1")]
    check(len(mine) >= 1, f"x2 recorded one import ({len(mine)} imp_x1* entries)", names[:5])

    print("\n== 4. x2's CCI claim lands ==")
    call(X2, "/mine", "POST", {})
    time.sleep(1)
    _, u2b = call(X2, "/utxos")
    bob_utxos = [u for u in u2b.get("utxos", []) if u["addr"] == "bob"]
    cross = [u for u in bob_utxos if u.get("chain_id") != "x2"]
    native = [u for u in bob_utxos if u.get("chain_id") == "x2"]
    print(f"    bob's UTXOs: {len(bob_utxos)} (cross-chain form {len(cross)} / native {len(native)})")
    check(len(native) >= 1, "claim converted the cross-chain UTXO to its native form")

    print("\n== 5. x2 can spend the money out ==")
    st, tr = call(X2, "/transfer", "POST",
                  {"from": "bob", "to": "carol", "amount": 150, "remark": "cc-spend"})
    check(st == 200, f"bob on x2 sent 150 to carol ({st})", tr)
    call(X2, "/mine", "POST", {})
    _, bal = call(X2, "/accounts")
    accts = bal.get("accounts") or []
    carol = next((a.get("balance") for a in accts
                  if a.get("account") == "carol"), None)
    check(carol == carol_before + 150, f"carol balance +150 ({carol_before} -> {carol})",
          [(a.get("account"), a.get("balance")) for a in accts])

    print("\n== 6. sender cursor (no re-push) ==")
    _, log = call(X1, "/state")
    print(f"    x1 submitted={log.get('submitted_height')} height={log.get('height')}")
    bob_before_idle = bob_now()
    _, s2b = call(X2, "/state")
    sup_before = s2b.get("total_supply")
    time.sleep(12)
    bob_idle = bob_now()
    _, s2c = call(X2, "/state")
    check(bob_idle == bob_before_idle,
          f"a repeated push did not double the balance (bob {bob_before_idle} -> {bob_idle})")
    check((s2c.get("total_supply") or 0) == (sup_before or 0),
          f"x2 total supply did not increase again ({sup_before} -> {s2c.get('total_supply')})")

    print("\n" + "=" * 56)
    if FAIL:
        print(f"✗ {len(FAIL)} failed:")
        for f in FAIL:
            print("   -", f)
        return 1
    print("✓ all passed (CCO → push → import → claim → spend)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
