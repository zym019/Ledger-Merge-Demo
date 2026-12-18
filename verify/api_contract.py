#!/usr/bin/env python3
import json
import sys
import urllib.error
import urllib.request

GO = "http://127.0.0.1:8401"
PY = "http://127.0.0.1:8402"

PROBES = [
    ("GET", "/", None),
    ("GET", "/healthz", None),
    ("GET", "/state", None),
    ("GET", "/utxos", None),
    ("GET", "/headers", None),
    ("GET", "/blocks?from=0&count=2", None),
    ("GET", "/txs?from=0&count=2", None),
    ("GET", "/accounts", None),
    ("GET", "/identity", None),
    ("GET", "/ref", None),
    ("GET", "/offline/accounts", None),
    ("GET", "/tx?txid=" + "00" * 32, None),
    ("GET", "/spv?txid=" + "00" * 32, None),
    ("GET", "/header_by_hash?hash=" + "00" * 32, None),
    ("GET", "/y_block?height=0", None),
    ("GET", "/auth?hash=" + "00" * 32, None),
    ("POST", "/submit", {}),
    ("POST", "/transfer", {}),
    ("POST", "/transfer/batch", {}),
    ("POST", "/cco", {}),
    ("POST", "/quote", {}),
    ("POST", "/quote/verify", {}),
    ("POST", "/offline/issue", {}),
    ("POST", "/offline/renew", {}),
    ("POST", "/offline/reclaim", {}),
    ("POST", "/consolidate", {}),
    ("POST", "/authorize", {}),
    ("POST", "/register", {}),
    ("POST", "/import", {}),
    ("POST", "/sync", {}),
    ("POST", "/resync", {}),
    ("POST", "/mine", {}),
]

ALLOW = {
    ("/identity", "bls_backend"),
    ("/identity", "sig_modes"),
    ("/offline/accounts", "grace_blocks"),
    ("/state", "storage"),
    ("/state", "page"),
    ("/state", "txid_index"),
    ("/state", "y_pubkey"),
    ("/state", "y_url"),
    ("/state", "imported_count"),
    ("/state", "blocks"),
    ("/accounts", "chain_id"),
}


def call(base, method, path, body):
    data = json.dumps(body).encode() if body is not None else None
    hdr = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(base + path, data=data, headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, timeout=(120 if str(method).upper() == "POST" else 25)) as r:
            raw = r.read() or b"{}"
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, {"_raw": raw.decode("utf-8", "replace")[:120]}
    except urllib.error.HTTPError as e:
        raw = e.read() or b"{}"
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"_raw": raw.decode("utf-8", "replace")[:120]}
    except Exception as e:
        return 0, {"error": f"{type(e).__name__}: {e}"}


def keyset(v):
    if isinstance(v, dict):
        return set(v.keys())
    if isinstance(v, list):
        return keyset(v[0]) if v else set()
    return set()


def main():
    print(f"{'route':<34} {'status':<12} {'field diff'}")
    print("-" * 100)
    diffs, same, skipped = [], 0, 0
    for method, path, body in PROBES:
        sg, rg = call(GO, method, path, body)
        sp, rp = call(PY, method, path, body)
        route = f"{method} {path.split('?')[0]}"
        if sg != sp:
            diffs.append((route, "status code", f"go={sg} py={sp}",
                          {"go": rg, "py": rp}))
            print(f"{route:<34} {sg:>3} / {sp:<3}  ✗ status code differs")
            continue
        kg, kp = keyset(rg), keyset(rp)
        only_go = kg - kp
        only_py = kp - kg
        for r, f in ALLOW:
            if r == path.split("?")[0]:
                only_go.discard(f)
                only_py.discard(f)
        if only_go or only_py:
            d = []
            if only_go:
                d.append(f"Go has extra {sorted(only_go)}")
            if only_py:
                d.append(f"Python has extra {sorted(only_py)}")
            diffs.append((route, "fields", "; ".join(d), {"go": rg, "py": rp}))
            print(f"{route:<34} {sg:>3} / {sp:<3}  x {'; '.join(d)}")
            continue
        same += 1
        print(f"{route:<34} {sg:>3} / {sp:<3}  ✓")
    print("-" * 100)
    print(f"consistent {same} / differ {len(diffs)} / total {len(PROBES)}")
    if diffs:
        print("\ndifferences:")
        for route, kind, detail, raws in diffs:
            print(f"\n{route}  [{kind}] {detail}")
            g = json.dumps(raws["go"], ensure_ascii=False)[:260]
            p = json.dumps(raws["py"], ensure_ascii=False)[:260]
            print(f"  go: {g}")
            print(f"  py: {p}")
    return 0 if not diffs else 1


if __name__ == "__main__":
    sys.exit(main())
