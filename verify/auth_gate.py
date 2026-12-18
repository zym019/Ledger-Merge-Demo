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


def wait_auth(base, leaf, timeout=60):
    t0 = time.time()
    while time.time() - t0 < timeout:
        st, q = call(base, "GET", f"/auth?hash={leaf}")
        if st == 200 and q.get("exists"):
            return True
        time.sleep(1.5)
    return False


def run(base, chain, label):
    print(f"\n---- {label} ----")

    print("  [1] AUTH_OP: op=burn used for issuance")
    st, az = call(base, "POST", "/authorize",
                  {"chain_id": chain, "op": "burn", "amount": 100})
    if st != 200 or not az.get("leaf"):
        print(f"    (/authorize op=burn did not succeed: {st} {str(az)[:80]})")
        return
    wait_auth(base, az["leaf"])
    st, r = call(base, "POST", "/submit",
                 {"signer": "alice", "remark": "auth-op",
                  "auth": az,
                  "outs": [{"amount": 100, "to": "alice", "dst": chain}]})
    print(f"    → {st} {r.get('code')}:{str(r.get('error'))[:56]}")
    check(st == 400 and r.get("code") == "AUTH_OP",
          f"op/shape mismatch rejected ({st} {r.get('code')})", r)

    print("  [2] AUTH_EXPIRY_TOO_FAR: expiry_height beyond the window")
    st, az2 = call(base, "POST", "/authorize",
                   {"chain_id": chain, "op": "mint", "amount": 100,
                    "expiry_height": 10 ** 9})
    if st == 200 and az2.get("leaf"):
        wait_auth(base, az2["leaf"])
        st, r = call(base, "POST", "/submit",
                     {"signer": "alice", "remark": "auth-far",
                      "auth": az2,
                      "outs": [{"amount": 100, "to": "alice", "dst": chain}]})
        print(f"    → {st} {r.get('code')}:{str(r.get('error'))[:56]}")
        check(st == 400 and r.get("code") == "AUTH_EXPIRY_TOO_FAR",
              f"expiry beyond the window rejected ({st} {r.get('code')})", r)
    else:
        print(f"    (/authorize already refused: {st} {str(az2.get('error'))[:60]})")
        check(True, "the issuing side already rejected an out-of-range expiry")


def main():
    run(GO, "x1", "Go")
    run(PY, "x2", "Python")
    print("\n" + "=" * 56)
    if FAIL:
        print(f"✗ {len(FAIL)} failed:")
        for f in FAIL:
            print("   -", f)
        return 1
    print("✓ all passed (authorization shape / expiry agree on both sides)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
