#!/usr/bin/env python3
import os
import json
import sys
import time
import urllib.error
import urllib.request

_DEMO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_DEMO_ROOT, "chain"))
import identity_bls as IB

GO = "http://127.0.0.1:8401"
PY = "http://127.0.0.1:8402"
FAIL = []
import datetime as _dt


def fut(days):
    return (_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=days)).strftime("%Y%m%d")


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


def utxos(base):
    _, u = call(base, "GET", "/utxos")
    return u.get("utxos") or []


def seed(base, chain):
    st, az = call(base, "POST", "/authorize",
                  {"chain_id": chain, "op": "mint", "amount": 1000})
    if st != 200:
        return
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


def run(base, chain, label):
    print(f"\n---- {label} ----")
    seed(base, chain)
    old = f"bob~{fut(45)}~90"

    print("  [1] key issuance + top-up")
    st, iss = call(base, "POST", "/offline/issue", {"handle": old})
    check(st == 200, f"key issuance ({st})", iss)
    d_old = bytes.fromhex(iss.get("identity_priv") or "")
    st, r = call(base, "POST", "/transfer", {"from": "alice", "to": old, "amount": 200})
    check(st == 200, f"top up 200 ({st})", r)
    call(base, "POST", "/mine", {})

    print("  [2] stage 1: fetch the unsigned transaction")
    st, p1 = call(base, "POST", "/offline/renew", {"account": old})
    check(st == 200 and p1.get("ok"), f"stage 1 ({st})", p1)
    nxt = p1.get("to")
    check(bool(nxt) and nxt != old, f"next-period address {nxt}", nxt)
    print(f"    payload={str(p1.get('payload'))[:24]}…")

    print("  [3] negative: target is not the next period (back to main)")
    st, r = call(base, "POST", "/offline/renew", {"account": old, "to": "alice"})
    print(f"    → {st} {r.get('code')}:{str(r.get('error'))[:60]}")
    check(st == 400 and r.get("code") == "RENEW_BAD_TARGET",
          f"targeting main is rejected already at stage 1 ({st} {r.get('code')})", r)

    print("  [4] positive: sign the payload and submit")
    payload = bytes.fromhex(p1["payload"])
    sig = IB.sign_with_identity_priv(d_old, payload)
    st, p2 = call(base, "POST", "/offline/renew",
                  {"tx": p1["tx"], "signature": sig.hex()})
    check(st == 200 and p2.get("ok"), f"stage 2 accepted into the pool ({st})", p2)
    call(base, "POST", "/mine", {})
    rows = utxos(base)
    at_new = [x for x in rows if x.get("addr") == nxt]
    at_old = [x for x in rows if x.get("addr") == old]
    check(len(at_new) == 1 and at_new[0]["amount"] == 200,
          f"the whole balance moved to {nxt} ({len(at_new)} coins)", at_new)
    check(len(at_old) == 0, "the old address is empty", at_old)

    print("  [5] negative: signature mismatch ⇒ must be refused")
    st, p3 = call(base, "POST", "/offline/renew", {"account": nxt})
    if st == 200:
        d_wrong = IB.identity_priv(12345678901234567890, nxt)
        st, r = call(base, "POST", "/offline/renew",
                     {"tx": p3["tx"],
                      "signature": IB.sign_with_identity_priv(
                          d_wrong, bytes.fromhex(p3["payload"])).hex()})
        print(f"    → {st} {r.get('code')}:{str(r.get('error'))[:60]}")
        check(st == 403 or st == 400, f"a wrong signature was rejected ({st})", r)


def main():
    run(GO, "x1", "Go")
    run(PY, "x2", "Python")
    print("\n" + "=" * 56)
    if FAIL:
        print(f"✗ {len(FAIL)} failed:")
        for f in FAIL:
            print("   -", f)
        return 1
    print("✓ all passed (renewal / shape / signature / negatives)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
