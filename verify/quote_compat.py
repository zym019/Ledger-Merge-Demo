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
CFG_PATH = os.path.join(_DEMO_ROOT, "config.x1.json")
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


def main():
    cfg = C.load(CFG_PATH)
    py_pub = cfg["bls_pub"]
    py_master = int(cfg["bls_master"])
    cap = int((cfg.get("params") or {}).get("offline_max_amount") or 200)
    AMT = min(700, cap) if cap > 0 else 700
    print(f"    quote amount={AMT} (offline_max_amount={cap})")
    print(f"Python side P_pub = {py_pub[:24]}…")

    st, ident = call(X1, "/identity")
    go_pub = ident.get("bls_pub") or ""
    if not go_pub:
        go_pub = ident.get("bls_pub_hex") or ""
    print(f"Go side P_pub     = {go_pub[:24]}…" if go_pub else "Go side P_pub     = (not exposed by the API)")

    print("\n== 1. P_pub agree (same derivation convention) ==")
    check(go_pub == py_pub, "P_pub is byte-identical on both sides",
          f"go={go_pub[:32]} py={py_pub[:32]}")

    print("\n== 2. /quote with fixed bts/rand ⇒ recompute ==")
    bts = int(time.time() * 1000)
    rand = 1234567890123456789
    body = {"to": "bob", "amount": AMT, "bts": bts, "rand": str(rand),
            "remark": "ui-offline"}
    st, q = call(X1, "/quote", "POST", body)
    check(st == 200 and q.get("ok"), f"Go /quote succeeded ({st})", q)
    print(f"    nonce={q.get('nonce')} b_id={q.get('b_id')}")
    print(f"    b_sig={str(q.get('b_sig'))[:32]}…")

    to_b = model.recipient_from_json("bob")
    nonce_py = model.ticket_nonce(rand, bts)
    bid_py = "bob-" + IB.default_key_expiry(int(cfg["params"].get("offline_key_days", 365)))
    payload_py = model.quote_payload("x1", to_b, AMT, nonce_py, bts, "ui-offline")
    sig_py = IB.sign(py_master, bid_py, payload_py)

    check(q.get("nonce") == nonce_py.hex(), "same nonce",
          (q.get("nonce"), nonce_py.hex()))
    check(q.get("b_id") == bid_py, "same b_id", (q.get("b_id"), bid_py))
    check(q.get("b_sig") == sig_py.hex(), "sigma_B is byte-identical (BLS determinism)",
          (str(q.get("b_sig"))[:32], sig_py.hex()[:32]))
    digest_py = __import__("hashlib").sha256(payload_py).hexdigest()
    check(q.get("b_payload_digest") == digest_py, "same quote digest",
          (q.get("b_payload_digest"), digest_py))

    print("\n== 3. Python verifies Go's signature ==")
    ok = IB.verify(bytes.fromhex(py_pub), bid_py, payload_py,
                   bytes.fromhex(q.get("b_sig") or ""))
    check(ok, "identity_bls.verify passes (signed by Go, verified by Python)", ok)

    print("\n== 4. /quote/verify (requires a local pin) ==")
    st, v = call(X1, "/quote/verify", "POST", {"quote": q,
                                              "expect_addr": "bob",
                                              "expect_amount": AMT})
    if st == 409 and (v.get("code") == "TRUST_ANCHOR_MISSING"):
        print(f"    ⚠ nothing pinned locally ({v.get('error','')[:60]}…) ⇒ refused by design here")
        print("    pin the trust root first, then verify:")
    else:
        check(st == 200 and v.get("verified") is True,
              f"/quote/verify passed ({st})", v)

    print("\n" + "=" * 56)
    if FAIL:
        print(f"✗ {len(FAIL)} failed:")
        for f in FAIL:
            print("   -", f)
        return 1
    print("✓ all passed (P_pub / ticket number / b_id / σ_B agree at four levels)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
