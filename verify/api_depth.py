#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

GO = "http://127.0.0.1:8401"
PY = "http://127.0.0.1:8402"

ROWS = []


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
            return e.code, {"_raw": raw.decode("utf-8", "replace")[:150]}
    except Exception as e:
        return 0, {"error": f"{type(e).__name__}: {e}"}


def probe(name, method, path, body, judge):
    sg, rg = call(GO, method, path, body)
    sp, rp = call(PY, method, path, body)
    vg, ng = judge(sg, rg)
    vp, np_ = judge(sp, rp)
    ROWS.append((name, f"{method} {path}", (sg, vg, ng), (sp, vp, np_)))
    mark = "✓" if vg == vp == "DONE" else ("~" if vg == vp else "✗")
    print(f"{mark} {name:<26} go={sg}/{vg:<9} py={sp}/{vp:<9} {ng if vg != 'DONE' else ''}")


def is_stub(status, resp):
    code = str(resp.get("code") or "")
    err = str(resp.get("error") or "")
    if status == 501 or code == "NOT_IMPLEMENTED":
        return True
    if "not implemented on the Go side" in err:
        return True
    return False


def j_impl(tag):
    def _f(status, resp):
        if is_stub(status, resp):
            return "STUB", str(resp.get("error"))[:52]
        if status >= 400:
            return "ERR", str(resp.get("error") or resp.get("code"))[:52]
        if tag == "reclaim" and (resp.get("reclaimed") in (0, [], None)
                                 and not resp.get("errors")):
            return "BOTH_EMPTY", "nothing to sweep back (there may genuinely be no expired accounts)"
        return "DONE", ""
    return _f


def main():
    for base, tag in ((GO, "go"), (PY, "py")):
        st, az = call(base, "POST", "/authorize",
                      {"chain_id": "x1" if base == GO else "x2",
                       "op": "mint", "amount": 1000})
        if st == 200 and az.get("leaf"):
            call(base, "POST", "/mine", {})
            for _ in range(20):
                _, q = call(base, "GET", f"/auth?hash={az['leaf']}")
                if q.get("exists"):
                    break
                time.sleep(1.5)
            call(base, "POST", "/submit",
                 {"signer": "alice", "remark": "seed",
                  "auth": az,
                  "outs": [{"amount": 1000, "to": "alice",
                            "dst": "x1" if base == GO else "x2"}]})
            call(base, "POST", "/mine", {})

    print("\n=== 1. offline account lifecycle ===")
    probe("issue (key issuance)", "POST", "/offline/issue",
          {"handle": "alice~20270501~90", "main": "alice", "expiry_height": 5000},
          j_impl("issue"))
    probe("renew (renewal)", "POST", "/offline/renew",
          {"account": "alice~20270501~90"}, j_impl("renew"))
    probe("reclaim (sweep back)", "POST", "/offline/reclaim",
          {"max_txs": 8}, j_impl("reclaim"))

    print("\n=== 2. three transfer forms ===")
    probe("transfer (custodial)", "POST", "/transfer",
          {"from": "alice", "to": "bob", "amount": 10}, j_impl("transfer"))
    probe("transfer batch", "POST", "/transfer/batch",
          {"from": "alice", "to": [{"addr": "carol", "amount": 5}]}, j_impl("batch"))
    probe("transfer (offline ticket)", "POST", "/transfer",
          {"decls": [{"offline": True}]}, j_impl("decl"))

    print("\n=== 3. cross-chain two stages ===")
    probe("cco stage 1", "POST", "/cco",
          {"account": "alice", "amount": 100, "dst": "x2", "to": "bob"}, j_impl("cco"))
    probe("cco stage 2", "POST", "/cco",
          {"signature": "00" * 64, "cco": {"tx": {}}}, j_impl("cco2"))

    print("\n=== 4. submit / block production ===")
    probe("submit empty tx", "POST", "/submit", {"signer": "alice", "outs": []},
          j_impl("submit"))
    probe("consolidate", "POST", "/consolidate", {"max_txs": 4}, j_impl("cons"))
    probe("mine", "POST", "/mine", {}, j_impl("mine"))
    probe("sync", "POST", "/sync", {}, j_impl("sync"))
    probe("resync", "POST", "/resync", {}, j_impl("resync"))

    print("\n=== 5. read-only views (once data exists) ===")
    probe("state", "GET", "/state", None, j_impl("state"))
    probe("accounts", "GET", "/accounts", None, j_impl("accounts"))
    probe("offline/accounts", "GET", "/offline/accounts", None, j_impl("oa"))
    probe("identity", "GET", "/identity", None, j_impl("id"))
    probe("ref", "GET", "/ref", None, j_impl("ref"))

    print("\n" + "=" * 96)
    stubs = [(n, g, p) for n, _, g, p in ROWS if g[1] == "STUB" or p[1] == "STUB"]
    diffs = [(n, g, p) for n, _, g, p in ROWS if g[1] != p[1]]
    print(f"{len(ROWS)} items: stubs {len(stubs)}, behaviour mismatches {len(diffs)}")
    if stubs:
        print("\nstubs / not implemented:")
        for n, g, p in stubs:
            who = ("Go" if g[1] == "STUB" else "") + ("Python" if p[1] == "STUB" else "")
            print(f"  · {n:<24} [{who}]  {g[2] or p[2]}")
    if diffs:
        print("\nbehaviour mismatch:")
        for n, g, p in diffs:
            print(f"  · {n:<24} go={g[0]}/{g[1]} py={p[0]}/{p[1]}"
                  f"  |  {g[2][:40]}  vs  {p[2][:40]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
