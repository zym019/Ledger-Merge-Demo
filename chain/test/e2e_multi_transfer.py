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


def chk(tag, cond, extra=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  \u2713 " + tag)
    else:
        _FAIL += 1
        print("  \u2717 " + tag + ("\n      " + str(extra) if extra else ""))


def wait(fn, timeout=180, step=1.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            v = fn()
            if v:
                return v
        except Exception:
            pass
        time.sleep(step)
    return None


def st():
    return http(X1 + "/state")


def mined(h0):
    return bool(wait(lambda: st().get("height", 0) > h0
                     and st().get("mempool", 1) == 0))


def main():
    print("== 0) empty-chain self-check ==")
    chk("x1 is online with an empty chain",
        "chain_id" in st() and st().get("height", -1) == 0, st().get("height"))

    print("\n== 1) mint 1000 to alice ==")
    a = http(X1 + "/authorize", {"op": "mint", "chain_id": "x1", "amount": 1000})
    wait(lambda: (http(X1 + "/auth?hash=" + str(a.get("leaf"))) or {}).get("exists"), 60)
    r = http(X1 + "/submit", {"signer": "alice", "remark": "mint", "ins": [],
                              "outs": [{"amount": 1000, "to": "alice", "dst": "x1"}],
                              "auth": a})
    chk("the mint is accepted", bool(r.get("ok")), str(r)[:250])
    chk("a block is produced", mined(0))
    chk("the real proof passes and y records h0", bool(wait(
        lambda: st().get("submitted_height", -1) >= 0, 180)))

    print("\n== 2) 3 consecutive /transfer calls (deliberately without waiting for a block) ==")
    h0 = st().get("height", 0)
    for who, amt in (("bob", 300), ("carol", 200), ("dave", 150)):
        r = http(X1 + "/transfer", {"from": "alice", "addr": who,
                                    "amount": amt, "remark": "multi"})
        chk("paying " + who + " " + str(amt) + " accepted (1in/2out)",
            bool(r.get("ok")) and r.get("shape") == "1in/2out", str(r)[:250])
    chk("all 3 txs are in the same mempool", st().get("mempool") == 3, st().get("mempool"))
    chk("a block is produced", mined(h0))
    _blks = st().get("blocks") or []
    _last = _blks[-1] if _blks else None
    chk("3 txs in one block (the final block)",
        isinstance(_last, dict) and len(_last.get("txs") or []) == 3, _last)

    print("\n== 3) paying bob, who already has a balance, 50 => auto-merged into in[1] ==")
    h0 = st().get("height", 0)
    r = http(X1 + "/transfer", {"from": "alice", "addr": "bob",
                                "amount": 50, "remark": "multi-merge"})
    chk("accepted with shape=2in/2out (the old UTXO was merged in)",
        bool(r.get("ok")) and r.get("shape") == "2in/2out", str(r)[:250])
    chk("a block is produced", mined(h0))

    print("\n== 4) real proof + balances/coin counts ==")
    chk("y advances its recorded height (the real proof passed)", bool(wait(
        lambda: st().get("submitted_height", -1) >= 2, 240)),
        st().get("submitted_height"))
    acc = {x["account"]: x for x in
           (http(X1 + "/accounts") or {}).get("accounts") or []}
    for who, amt in (("bob", 350), ("carol", 200), ("dave", 150),
                     ("alice", 300)):
        x = acc.get(who) or {}
        chk(who + " balance " + str(amt) + " in 1 coin",
            x.get("balance") == amt and x.get("utxo_count") == 1,
            {k: x.get(k) for k in ("balance", "utxo_count")})
    chk("every account with a balance holds exactly 1 coin",
        all(x.get("utxo_count") == 1 for x in acc.values()
            if (x.get("balance") or 0) > 0),
        {k: (v.get("balance"), v.get("utxo_count")) for k, v in acc.items()})
    chk("the total supply is conserved at 1000", st().get("total_supply") == 1000,
        st().get("total_supply"))

    print("\n== result: %d passed / %d failed ==" % (_PASS, _FAIL))
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
