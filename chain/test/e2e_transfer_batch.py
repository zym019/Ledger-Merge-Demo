#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

X1 = "http://127.0.0.1:8401"
_PASS, _FAIL = 0, 0


def http(url, obj=None, timeout=90):
    if obj is None:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read())
    req = urllib.request.Request(url, data=json.dumps(obj).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode()[:400]}


def err_code(resp):
    try:
        return json.loads(resp.get("body") or "{}").get("code")
    except (ValueError, TypeError):
        return None


def chk(tag, cond, extra=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  \u2713 " + tag)
    else:
        _FAIL += 1
        print("  \u2717 " + tag + ("\n      " + str(extra) if extra else ""))


def wait(fn, timeout=180):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(1.0)
    return None


def st():
    return http(X1 + "/state")


def main():
    print("== 0) empty chain ==")
    chk("x1 is online with an empty chain", st().get("height", -1) == 0, st().get("height"))

    print("\n== 1) mint 1000 to alice ==")
    a = http(X1 + "/authorize", {"op": "mint", "chain_id": "x1", "amount": 1000})
    wait(lambda: (http(X1 + "/auth?hash=" + str(a.get("leaf"))) or {}).get("exists"), 60)
    r = http(X1 + "/submit", {"signer": "alice", "remark": "mint", "ins": [],
                              "outs": [{"amount": 1000, "to": "alice", "dst": "x1"}],
                              "auth": a})
    chk("the mint is accepted", bool(r.get("ok")), str(r)[:200])
    chk("a block is produced", bool(wait(lambda: st().get("height", 0) >= 1
                          and st().get("mempool", 1) == 0)))
    chk("the real proof passes and y records it", bool(wait(
        lambda: st().get("submitted_height", -1) >= 0, 180)))

    print("\n== 2) atomic failure: the 2nd tx pays self => the whole batch is rejected ==")
    bad = http(X1 + "/transfer/batch",
               {"from": "alice", "remark": "bad",
                "to": [{"addr": "bob", "amount": 100},
                       {"addr": "alice", "amount": 100}]})
    chk("the whole batch is rejected (SELF_TRANSFER)",
        err_code(bad) == "SELF_TRANSFER", str(bad)[:250])
    chk("**0 txs in the pool (no partial success)**", st().get("mempool") == 0,
        st().get("mempool"))
    acc0 = {x["account"]: x for x in
            (http(X1 + "/accounts") or {}).get("accounts") or []}
    chk("alice still has 1000 (the ledger is unchanged)",
        (acc0.get("alice") or {}).get("balance") == 1000,
        (acc0.get("alice") or {}).get("balance"))
    chk("bob has no balance", not (acc0.get("bob") or {}).get("balance"))

    print("\n== 3) the whole batch succeeds: 3 txs in one request ==")
    r = http(X1 + "/transfer/batch",
             {"from": "alice", "remark": "batch",
              "to": [{"addr": "bob", "amount": 300},
                     {"addr": "carol", "amount": 200},
                     {"addr": "dave", "amount": 150}]})
    chk("mode=batch / count=3",
        bool(r.get("ok")) and r.get("mode") == "batch" and r.get("count") == 3,
        str(r)[:300])
    chk("all 3 txs are in the same mempool", st().get("mempool") == 3, st().get("mempool"))
    chk("a block is produced", bool(wait(lambda: st().get("height", 0) >= 2
                          and st().get("mempool", 1) == 0)))
    chk("the real proof passes and y records it", bool(wait(
        lambda: st().get("submitted_height", -1) >= 1, 240)),
        st().get("submitted_height"))

    print("\n== 4) balances / coin counts / conservation ==")
    acc = {x["account"]: x for x in
           (http(X1 + "/accounts") or {}).get("accounts") or []}
    for who, n in (("bob", 300), ("carol", 200), ("dave", 150),
                   ("alice", 350)):
        x = acc.get(who) or {}
        chk(who + " balance " + str(n) + " in 1 coin",
            x.get("balance") == n and x.get("utxo_count") == 1,
            {k: x.get(k) for k in ("balance", "utxo_count")})
    chk("the total supply is conserved at 1000", st().get("total_supply") == 1000,
        st().get("total_supply"))

    print("\n== 5) an over-limit total => rejected at precheck, still no partial state in the pool ==")
    bad2 = http(X1 + "/transfer/batch",
                {"from": "alice", "remark": "over",
                 "to": [{"addr": "bob", "amount": 600},
                        {"addr": "carol", "amount": 600}]})
    chk("the whole batch is rejected (INSUFFICIENT)",
        err_code(bad2) == "INSUFFICIENT", str(bad2)[:250])
    chk("0 txs in the pool", st().get("mempool") == 0, st().get("mempool"))

    print("\n== result: %d passed / %d failed ==" % (_PASS, _FAIL))
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
