#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

GO = "http://127.0.0.1:8401"
PY = "http://127.0.0.1:8402"

EXTRA_OK = set()
PY_ONLY_OK = {("/state", "imported"), ("/state", "imported_count"),
              ("/state", "storage"), ("/state", "page"), ("/state", "txid_index")}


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
            return e.code, {"_raw": raw.decode("utf-8", "replace")[:160]}
    except Exception as e:
        try:
            req = urllib.request.Request(base + path, data=data, headers=hdr, method=method)
            with urllib.request.urlopen(req, timeout=(timeout if str(method).upper() == "POST" else min(timeout, 20))) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raw = e.read() or b"{}"
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {"_raw": raw.decode("utf-8", "replace")[:160]}
        except Exception as e2:
            return 0, {"error": f"{type(e).__name__}: {e} / retry: {type(e2).__name__}: {e2}"}


def mine_and_wait(base, chain):
    call(base, "POST", "/mine", {})
    for _ in range(90):
        _, s = call(base, "GET", "/state")
        if (s.get("submitted_height") or -1) >= (s.get("height") or 0) - 1:
            return
        time.sleep(2.0)


def collect(base, chain):
    out = {}

    def rec(tag, path, st, r):
        out[path] = (st, set(r.keys()) if isinstance(r, dict) else set())

    st, az = call(base, "POST", "/authorize",
                  {"chain_id": chain, "op": "mint", "amount": 1000})
    rec("authorize", "/authorize", st, az)
    call(base, "POST", "/mine", {})
    for _ in range(90):
        _, q = call(base, "GET", f"/auth?hash={az['leaf']}")
        if q.get("exists"):
            break
        time.sleep(2.0)
    st, r = call(base, "POST", "/submit",
                 {"signer": "alice", "remark": "seed", "auth": az,
                  "outs": [{"amount": 1000, "to": "alice", "dst": chain}]})
    rec("submit", "/submit", st, r)
    call(base, "POST", "/mine", {})

    st, r = call(base, "POST", "/transfer",
                 {"from": "alice", "to": "bob", "amount": 10})
    rec("transfer", "/transfer", st, r)
    call(base, "POST", "/mine", {})

    st, r = call(base, "POST", "/transfer/batch",
                 {"from": "alice", "to": [{"addr": "carol", "amount": 5}]})
    rec("batch", "/transfer/batch", st, r)
    call(base, "POST", "/mine", {})

    st, r = call(base, "POST", "/cco",
                 {"account": "alice", "amount": 100, "dst": "x3", "to": "bob"})
    rec("cco", "/cco", st, r)
    call(base, "POST", "/mine", {})

    st, r = call(base, "POST", "/quote", {"to": "bob", "amount": 50})
    rec("quote", "/quote", st, r)

    for p in ("/consolidate", "/mine", "/sync", "/resync"):
        st, r = call(base, "POST", p, {})
        rec(p, p, st, r)

    for p in ("/", "/state", "/utxos", "/accounts", "/identity", "/ref",
              "/offline/accounts", "/headers", "/blocks?from=0&count=3",
              "/txs?from=0&count=3"):
        st, r = call(base, "GET", p)
        rec(p, p.split("?")[0], st, r)
    return out


def main():
    print("collecting Go (x1)…")
    g = collect(GO, "x1")
    print("collecting Python (x2)…")
    p = collect(PY, "x2")

    print("\n" + "=" * 92)
    print(f"{'route':<22} {'status':<10} diff")
    print("-" * 92)
    diffs = 0
    for path in sorted(set(g) | set(p)):
        if path not in g or path not in p:
            print(f"{path:<22} only one side has it")
            diffs += 1
            continue
        sg, kg = g[path]
        sp, kp = p[path]
        if sg != 200 or sp != 200:
            mark = "✓" if sg == sp else "✗"
            if sg != sp:
                diffs += 1
            print(f"{mark} {path:<20} {sg}/{sp}   (not 200, status code only)")
            continue
        miss = kp - kg
        extra = kg - kp
        for rz, f in PY_ONLY_OK:
            if rz == path:
                miss.discard(f)
        for rz, f in EXTRA_OK:
            if rz == path:
                extra.discard(f)
        if miss or extra:
            diffs += 1
            s = []
            if miss:
                s.append(f"Go is missing {sorted(miss)}")
            if extra:
                s.append(f"Go has extra {sorted(extra)}")
            print(f"✗ {path:<20} {sg}/{sp}   {'; '.join(s)}")
        else:
            print(f"✓ {path:<20} {sg}/{sp}   consistent ({len(kg)} keys)")
    print("-" * 92)
    print(f"differences: {diffs} / total {len(set(g) | set(p))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
