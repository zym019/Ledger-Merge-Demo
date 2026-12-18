#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

X1 = "http://127.0.0.1:8401"
X2 = "http://127.0.0.1:8402"

FAIL = []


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


def wait_for(fn, want, timeout=120, interval=3, what=""):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        last = fn()
        if want(last):
            return last, True
        time.sleep(interval)
    print(f"    (timed out after {timeout}s: {what}, last={last})")
    return last, False


def bal_of(base, who):
    _, a = call(base, "/accounts")
    lst = a.get("accounts") or []
    return next((x.get("balance") for x in lst if x.get("account") == who), 0) or 0


def main():
    print("== 0. baseline ==")
    dave0 = bal_of(X1, "dave")
    bob2 = bal_of(X2, "bob")
    print(f"    x1 dave = {dave0}; x2 bob = {bob2}")
    if bob2 < 200:
        print("  ✗ x2 bob has less than 200, run cross_chain.py first to prepare")
        return 1

    print("\n== 1. x2 exports 200 to dave on x1 ==")
    st, cco = call(X2, "/cco", "POST",
                   {"account": "bob", "amount": 200, "dst": "x1", "to": "dave"})
    check(st == 200 and cco.get("ok"), f"/cco on x2 succeeded ({st})", cco)
    print(f"    mode={cco.get('mode')} txid={str(cco.get('txid'))[:16]}…")
    call(X2, "/mine", "POST", {})
    H = (call(X2, "/state")[1].get("height") or 1) - 1
    got, okw = wait_for(lambda: call(X2, "/state")[1],
                        lambda r: (r.get("submitted_height") or -1) >= H,
                        120, 3, "the CCO block on x2 was accepted by y")
    check(okw, f"h{H} on x2 was accepted by y (submitted={got.get('submitted_height')})")

    print("\n== 2. wait for the x2 push + x1 import ==")

    def dave_now():
        return bal_of(X1, "dave")

    d, arrived = wait_for(dave_now, lambda v: v >= dave0 + 200, 150, 3, "x1 received 200")
    check(arrived, f"dave balance on x1 +200 ({dave0} -> {d})")

    _, ref = call(X1, "/ref")
    names = ref.get("ref") or []
    mine = [n for n in names if n.startswith("imp_x2")]
    check(len(mine) >= 1, f"x1 recorded the import ({len(mine)} imp_x2* entries)", names[:5])

    print("\n== 3. x1's CCI claim block ==")
    st, mined = call(X1, "/mine", "POST", {})
    print(f"    /mine → {st} {str(mined)[:180]}")
    time.sleep(1)
    _, ub = call(X1, "/utxos")
    dave_u = [u for u in ub.get("utxos", []) if u.get("addr") == "dave"]
    cross = [u for u in dave_u if u.get("chain_id") != "x1"]
    native = [u for u in dave_u if u.get("chain_id") == "x1"]
    print(f"    dave's UTXOs: {len(dave_u)} (cross-chain form {len(cross)} / native {len(native)})")
    check(len(native) >= 1, "claim converted the cross-chain UTXO to its native form",
          [{"chain_id": u.get("chain_id"), "amount": u.get("amount")} for u in dave_u])

    print("\n== 4. dave on x1 can spend the money ==")
    st, tr = call(X1, "/transfer", "POST",
                  {"from": "dave", "to": "alice", "amount": 80, "remark": "back-spend"})
    check(st == 200, f"dave sent 80 to alice ({st})", tr)
    call(X1, "/mine", "POST", {})
    time.sleep(1)
    a = bal_of(X1, "alice")
    check(a >= 80, f"alice balance >= 80 ({a})")

    print("\n== 5. the CCI block x1 produced also reaches y ==")
    _, s1 = call(X1, "/state")
    tip, sub = s1.get("height", 0) - 1, s1.get("submitted_height")
    got, okw = wait_for(lambda: call(X1, "/state")[1],
                        lambda r: (r.get("submitted_height") or -1) >= tip,
                        120, 3, "the CCI block was accepted by y")
    check(okw, f"the block with the CCI was accepted by y (tip={tip} submitted={got.get('submitted_height')})")

    print("\n" + "=" * 56)
    if FAIL:
        print(f"✗ {len(FAIL)} failed:")
        for f in FAIL:
            print("   -", f)
        return 1
    print("✓ all passed (x2 CCO → x1 import → claim → spend → onto y)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
