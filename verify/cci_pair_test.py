#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

X1 = "http://127.0.0.1:8401"
X2 = "http://127.0.0.1:8402"
TO = "dave"
AMT = 10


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
            return e.code, {"_raw": raw.decode("utf-8", "replace")[:200]}
    except Exception as e:
        return 0, {"error": f"{type(e).__name__}: {e}"}


def bal(who):
    _, a = call(X1, "/accounts")
    for x in a.get("accounts") or []:
        if x.get("account") == who:
            return x.get("balance") or 0
    return 0


def wait(fn, ok, secs=150, step=3, what=""):
    t0 = time.time()
    last = None
    while time.time() - t0 < secs:
        last = fn()
        if ok(last):
            return last, True
        time.sleep(step)
    print(f"    ! timed out waiting for {what}, last value={last}")
    return last, False


def main():
    _, st = call(X1, "/state")
    h0, sub0 = st.get("height") or 0, st.get("submitted_height") or 0
    _, ub = call(X1, "/utxos")
    native = [u for u in (ub.get("utxos") or [])
              if u.get("addr") == TO and u.get("chain_id") == "x1"]
    print(f"start: x1 height={h0} submitted={sub0}; {TO} holds {len(native)} native UTXO(s)")
    if not native:
        print(f"   {TO} has no native UTXO ⇒ transfer 5 first to create the pairing precondition")
        stt, tr = call(X1, "/transfer", "POST",
                       {"from": "alice", "addr": TO, "amount": 5,
                        "remark": "pair-pre"})
        print(f"   /transfer → {stt}")
        if stt != 200:
            print("✗ setup failed", tr)
            return 2
        call(X1, "/mine", "POST", {})
        time.sleep(2)
        _, ub2 = call(X1, "/utxos")
        native = [u for u in (ub2.get("utxos") or [])
                  if u.get("addr") == TO and u.get("chain_id") == "x1"]
        if not native:
            print("✗ still no native UTXO after preparation")
            return 2

    b0 = bal(TO)
    stc, cco = call(X2, "/cco", "POST", {"account": "bob", "amount": AMT,
                                         "dst": "x1", "to": TO})
    print(f"x2 /cco → {stc} mode={cco.get('mode')} txid={str(cco.get('txid'))[:16]}…")
    if stc != 200:
        print("✗ CCO failed", cco)
        return 1
    call(X2, "/mine", "POST", {})
    _, stx = call(X2, "/state")
    hx = (stx.get("height") or 1) - 1
    wait(lambda: call(X2, "/state")[1],
         lambda r: (r.get("submitted_height") or -1) >= hx, 150, 3, "x2 CCO block accepted by y")

    b, ok = wait(lambda: bal(TO), lambda v: v >= b0 + AMT, 180, 3, f"{TO} balance +{AMT}")
    print(f"x1 side {TO} balance {b0} → {b} ({'credited' if ok else 'not credited'})")
    if not ok:
        return 1

    call(X1, "/mine", "POST", {})
    time.sleep(2)

    _, bs = call(X1, "/blocks?from=0&count=999")
    blocks = bs.get("blocks") or []
    pair = None
    for b in blocks:
        rs = b.get("remarks") or []
        claim = [r for r in rs if r.startswith("cci-claim")]
        cons = [r for r in rs if r.startswith("consolidate:cci")]
        if claim and cons:
            pair = (b, claim, cons)
    tip = blocks[-1] if blocks else {}

    print(f"\nlatest block h{tip.get('height')}: {len(tip.get('txs') or [])} tx(s) {tip.get('remarks')}")
    if not pair:
        print("✗ no block with cci-claim + consolidate:cci together")
        return 1
    b, claim, cons = pair
    print(f"✓ paired block h{b['height']}: {len(b['txs'])} tx(s)")
    print(f"    claim : {claim}")
    print(f"    cons  : {cons}")

    _, st2 = call(X1, "/state")
    h, sub = st2.get("height") or 0, st2.get("submitted_height") or 0
    got, okw = wait(lambda: call(X1, "/state")[1],
                    lambda r: (r.get("submitted_height") or -1) >= b["height"],
                    240, 4, f"h{b['height']} onto y")
    print(f"✓ h{b['height']} recorded by y (height={h} submitted={(got or {}).get('submitted_height')})"
          if okw else f"✗ h{b['height']} not onto y (submitted={sub})")
    return 0 if okw else 1


if __name__ == "__main__":
    sys.exit(main())
