#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

GO = "http://127.0.0.1:8401"
PY = "http://127.0.0.1:8402"
FAIL = []

OLD = "alice~20200101~90"
import datetime as _dt
FUT = "alice~%s~90" % (_dt.datetime.now(_dt.timezone.utc)
                       + _dt.timedelta(days=30)).strftime("%Y%m%d")


def call(base, method, path, body=None, timeout=120):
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
            return e.code, {"_raw": raw.decode("utf-8", "replace")[:200]}
    except Exception as e:
        return 0, {"error": f"{type(e).__name__}: {e}"}


def check(cond, what, detail=None):
    if cond:
        print(f"  ✓ {what}")
    else:
        print(f"  ✗ {what}" + (f"  —— {detail}" if detail is not None else ""))
        FAIL.append(what)


def bal(base, who):
    _, a = call(base, "GET", "/accounts")
    for x in (a.get("accounts") or []):
        if x.get("account") == who:
            return x.get("balance") or 0
    return 0


def seed(base, chain):
    st, az = call(base, "POST", "/authorize",
                  {"chain_id": chain, "op": "mint", "amount": 1000})
    if st != 200:
        return False
    call(base, "POST", "/mine", {})
    for _ in range(25):
        _, q = call(base, "GET", f"/auth?hash={az['leaf']}")
        if q.get("exists"):
            break
        time.sleep(1.2)
    call(base, "POST", "/submit",
         {"signer": "alice", "remark": "seed", "auth": az,
          "outs": [{"amount": 1000, "to": "alice", "dst": chain}]})
    call(base, "POST", "/mine", {})
    return True


def run(base, chain, label):
    print(f"\n---- {label} ----")
    seed(base, chain)

    print("  [1] key issuance (issue)")
    st, r = call(base, "POST", "/offline/issue", {"handle": OLD})
    check(st == 200 and r.get("ok"), f"key issuance succeeded ({st})", r)
    check(bool(r.get("identity_priv")) and len(r["identity_priv"]) == 64,
          "returns a 32B identity_priv (d(address))", str(r.get("identity_priv"))[:20])
    check(r.get("key_id") == OLD, "key_id = the address itself", r.get("key_id"))
    check(r.get("sweep_ms", 0) > r.get("expiry_ms", 0),
          "sweep_ms = expiry_ms + N days", (r.get("expiry_ms"), r.get("sweep_ms")))
    st2, r2 = call(base, "POST", "/offline/issue", {"handle": OLD})
    check(st2 == 409, f"a second issuance for the same address was rejected ({st2})", r2)

    print("  [2] top-up (to is an offline address ⇒ ordinary custodial transfer, no ticket needed)")
    before = bal(base, "alice")
    st, r = call(base, "POST", "/transfer",
                 {"from": "alice", "to": OLD, "amount": 200})
    check(st == 200, f"topped up into the pool ({st})", r)
    call(base, "POST", "/mine", {})
    st, u = call(base, "GET", "/utxos")
    pool = [x for x in (u.get("utxos") or []) if x.get("addr") == OLD]
    check(len(pool) == 1 and pool[0]["amount"] == 200,
          f"the offline pool holds 200 ({len(pool)} coins)", pool)

    print("  [3] an unexpired pool is not swept")
    st, r = call(base, "POST", "/offline/issue", {"handle": FUT})
    check(st == 200, f"a pool 30 days out can be issued ({st})", r)
    st, r = call(base, "POST", "/transfer", {"from": "alice", "to": FUT, "amount": 50})
    check(st == 200, f"topped up 50 into a not-yet-expired pool ({st})", r)
    call(base, "POST", "/mine", {})
    st, r = call(base, "POST", "/offline/reclaim", {"max_txs": 8})
    sched = [x.get("account") for x in (r.get("scheduled") or [])]
    check(FUT not in sched, "the not-yet-expired pool was not swept back", sched)

    print("  [4] an expired pool is swept (block-header time > time + N days)")
    st, u = call(base, "GET", "/utxos")
    pool_now = [x for x in (u.get("utxos") or []) if x.get("addr") == OLD]
    print(f"    (reported now: {OLD in sched}; sweep tx in the pool: {len(pool_now) > 0})")
    call(base, "POST", "/mine", {})
    st, u = call(base, "GET", "/utxos")
    left = [x for x in (u.get("utxos") or []) if x.get("addr") == OLD]
    check(len(left) == 0, "the address has no UTXO after the sweep (idempotent)", left)
    after = bal(base, "alice")
    check(after == before - 50, f"200 swept back to alice ({before} -> {after}, 50 left in the not-yet-expired pool)",
          (before, after))

    print("  [5] sweeping again ⇒ nothing happens")
    st, r = call(base, "POST", "/offline/reclaim", {"max_txs": 8})
    check(not r.get("scheduled"), "the second sweep found nothing to sweep", r.get("scheduled"))


def main():
    run(GO, "x1", "Go")
    run(PY, "x2", "Python")
    print("\n" + "=" * 56)
    if FAIL:
        print(f"✗ {len(FAIL)} failed:")
        for f in FAIL:
            print("   -", f)
        return 1
    print("✓ all passed (key issuance / top-up / expiry decision / sweep / idempotency)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
