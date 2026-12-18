#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

GO = "http://127.0.0.1:8401"
PY = "http://127.0.0.1:8402"
FAIL = []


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


def utxos(base, addr):
    _, u = call(base, "GET", "/utxos")
    return [x for x in (u.get("utxos") or []) if x.get("addr") == addr]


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

    print("  [1] IDENTITY_REFRESH: 1in/1out, same account and amount")
    us = utxos(base, "alice")
    if not us:
        check(False, "alice has a UTXO to test with", us)
        return
    u = us[0]
    st, r = call(base, "POST", "/submit",
                 {"signer": "alice", "remark": "refresh",
                  "ins": [{"ref": u["txid"], "index": u["index"], "src": chain}],
                  "outs": [{"amount": u["amount"], "to": "alice", "dst": chain}]})
    print(f"    → {st} {r.get('code')}:{str(r.get('error'))[:60]}")
    check(st == 400 and r.get("code") == "IDENTITY_REFRESH",
          f"identity refresh was rejected ({st} {r.get('code')})", r)

    print("  [2] MUST_CREDIT_RECIPIENT: the payee already holds a UTXO that was not merged in")
    call(base, "POST", "/transfer", {"from": "alice", "to": "bob", "amount": 100})
    call(base, "POST", "/mine", {})
    if not utxos(base, "bob"):
        check(False, "bob already holds one UTXO", utxos(base, "bob"))
        return
    us = utxos(base, "alice")
    u = us[0]
    st, r = call(base, "POST", "/submit",
                 {"signer": "alice", "remark": "no-credit",
                  "ins": [{"ref": u["txid"], "index": u["index"], "src": chain}],
                  "outs": [{"amount": 50, "to": "bob", "dst": chain},
                           {"amount": u["amount"] - 50, "to": "alice", "dst": chain}]})
    print(f"    → {st} {r.get('code')}:{str(r.get('error'))[:60]}")
    check(st == 400 and r.get("code") == "MUST_CREDIT_RECIPIENT",
          f"an unmerged input was rejected ({st} {r.get('code')})", r)


def main():
    run(GO, "x1", "Go")
    run(PY, "x2", "Python")
    print("\n" + "=" * 56)
    if FAIL:
        print(f"✗ {len(FAIL)} failed:")
        for f in FAIL:
            print("   -", f)
        return 1
    print("✓ all passed (both semantic checks agree on both sides)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
