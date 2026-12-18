#!/usr/bin/env python3
import json, time, urllib.request, urllib.error

GUI = "http://127.0.0.1:8400"
X2 = "http://127.0.0.1:8402"
FAIL = []

def call(base, path, method="GET", body=None, timeout=120):
    data = json.dumps(body).encode() if body is not None else None
    hdr = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(base + path, data=data, headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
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
    print(("  ✓ " if cond else "  ✗ ") + what + ("" if cond or detail is None else f"  —— {detail}"))
    if not cond:
        FAIL.append(what)

def wait_for(fn, want, timeout=120, interval=2, what=""):
    t0, last = time.time(), None
    while time.time() - t0 < timeout:
        last = fn()
        if want(last):
            return last, True
        time.sleep(interval)
    print(f"    (timeout {timeout}s: {what}, last={last})")
    return last, False

def main():
    st, s0 = call(X2, "/state")
    print(f"  baseline: x2 height={s0.get('height')} utxo={s0.get('utxo_count')} "
          f"supply={s0.get('total_supply')} submitted={s0.get('submitted_height')}")
    _, u = call(X2, "/utxos")
    bob = [x for x in u.get("utxos", []) if x["addr"] == "bob"]
    if not bob:
        print("  x bob has no UTXO on x2, cannot burn")
        return 1
    utxo = max(bob, key=lambda x: x["amount"])
    amt = int(utxo["amount"])
    print(f"  using bob's {amt} (txid={utxo['txid'][:16]}... idx={utxo['index']} slot={utxo['slot']})")

    print("\n== 1. y signs the burn authorization ==")
    st, az = call(X2, "/authorize", "POST", {"chain_id": "x2", "op": "burn", "amount": amt})
    check(st == 200 and bool(az.get("leaf")), f"authorization issued ({st})", az)
    if st != 200:
        return 1
    leaf = az["leaf"]
    call(GUI, "/seal", "POST", {})
    got, ok = wait_for(lambda: call(X2, f"/auth?hash={leaf}")[1],
                       lambda r: bool(r.get("exists")), 90, 2, "authorization on chain")
    check(ok, f"burn authorization is on y (height={got.get('y_height')})", got)

    print("\n== 2. spend the UTXO with 0 outputs (burn) ==")
    st, sub = call(X2, "/submit", "POST",
                   {"signer": "bob", "remark": "burn-test", "auth": az,
                    "ins": [{"ref": utxo["txid"], "index": utxo["index"], "src": "x2"}],
                    "outs": []})
    check(st == 200, f"burn admitted to the pool ({st})", sub)
    if st != 200:
        return 1

    print("\n== 3. produce a block + y verifies and records it ==")
    st, m = call(X2, "/mine", "POST", {})
    check(st == 200 and m.get("mined"), f"block produced ({st})", m)
    H = (call(X2, "/state")[1].get("height") or 1) - 1
    got, ok = wait_for(lambda: call(X2, "/state")[1],
                       lambda r: (r.get("submitted_height") or -1) >= H, 180, 2, f"h{H} accepted by y")
    check(ok, f"h{H} recorded by y (submitted={got.get('submitted_height')})", got)

    print("\n== 4. invariants ==")
    _, s1 = call(X2, "/state")
    check(int(s1.get("total_supply", 0)) == int(s0.get("total_supply", 0)) - amt,
          f"supply -{amt} ({s0.get('total_supply')} -> {s1.get('total_supply')})",
          (s0.get("total_supply"), s1.get("total_supply")))
    check(int(s1.get("utxo_count", 0)) == int(s0.get("utxo_count", 0)) - 1,
          f"UTXO count -1 ({s0.get('utxo_count')} -> {s1.get('utxo_count')})")
    _, y = call(GUI, "/state")
    print(f"    y: height={y.get('height')} chains={(y.get('chains') or {}).get('x2') if isinstance(y.get('chains'), dict) else y.get('chains')}")

    print("\n" + "=" * 56)
    print("PASS burn closed loop" if not FAIL else f"FAIL {len(FAIL)} item(s): {FAIL}")
    return 0 if not FAIL else 1

if __name__ == "__main__":
    raise SystemExit(main())
