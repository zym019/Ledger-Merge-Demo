import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from model import Transaction
from secp256k1 import N, privkey_to_pubkey

X1 = "http://127.0.0.1:8401"
PRIV = int.from_bytes(b"ui-phase2-self-custody", "big") % N or 1
ADDR = privkey_to_pubkey(PRIV).hex()
_PASS, _FAIL = 0, 0


def http(url, obj=None, timeout=90):
    if obj is None:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read())
    req = urllib.request.Request(
        url, data=json.dumps(obj).encode(),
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
        print("  ✓ " + tag)
    else:
        _FAIL += 1
        print("  ✗ " + tag + ("\n      " + str(extra) if extra else ""))


def wait(fn, timeout=120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            v = fn()
            if v:
                return v
        except Exception:
            pass
        time.sleep(1.0)
    return None


def wait_auth(a):
    leaf = (a or {}).get("leaf")
    return wait(lambda: (http(X1 + "/auth?hash=" + str(leaf)) or {}).get("exists"), 60)


def mined(prev_h):
    return bool(wait(lambda: (http(X1 + "/state").get("height", 0) > prev_h
                              and http(X1 + "/state").get("mempool", 1) == 0)))


def h():
    return http(X1 + "/state").get("height", 0)


def main():
    print("== 0) page + field contract ==")
    page = urllib.request.urlopen(X1 + "/", timeout=10).read().decode()
    for needle in ('id="tFrom"', 'id="cFrom"', 'id="gFrom"',
                   'id="planCard"', 'id="accts"', "POST /transfer/batch"):
        chk("the page contains " + needle, needle in page)
    chk("3) heading 'Pay one or many addresses'", "Pay one or many addresses" in page)
    chk("3) no longer explains itself via pair", "batch atomicity" in page)
    chk("section 3 calls /transfer/batch", "api('/transfer/batch'" in page)
    chk("section 3 is not a per-row loop", "for(let i = 0; i < rows.length" not in page)
    chk("4) offers only the mint / burn actions",
        '<option value="mint">' in page and '<option value="burn">' in page
        and 'value="spend_imported"' not in page)
    st = http(X1 + "/state")
    chk("empty chain", st.get("height", -1) == 0, st.get("height"))
    chk("/accounts returns an accounts array (the data source of the page balance view)",
        isinstance((http(X1 + "/accounts") or {}).get("accounts"), list))

    print("\n== 1) the page's mint body (section 4) ==")
    a = http(X1 + "/authorize", {"op": "mint", "chain_id": "x1", "amount": 1000})
    wait_auth(a)
    _leaf = a.get("leaf")
    _on_y = wait(lambda: (http(X1 + "/auth?hash=" + str(_leaf)) or {}).get("exists"), 60)
    chk("the authorization is on y (within one block period)", bool(_on_y))
    r = http(X1 + "/submit", {"signer": "alice", "remark": "mint", "ins": [],
                              "outs": [{"amount": 1000, "to": "alice", "dst": "x1"}],
                              "auth": a})
    chk("mint accepted", bool(r.get("ok")), str(r)[:250])
    chk("block produced", mined(0))
    st = http(X1 + "/state")
    u = (st.get("utxos") or [{}])[0]
    chk("UTXO fields are addr / amount / dst / slot (no pubkey/token)",
        "addr" in u and "pubkey" not in u and "token" not in u, u)
    _alu = [x for x in (st.get("utxos") or []) if x.get("addr") == "alice"]
    chk("alice's UTXO addr is the plaintext userId",
        bool(_alu) and all(k not in _alu[0] for k in ("pubkey", "token")),
        (st.get("utxos") or [])[:2])
    accts = (http(X1 + "/accounts") or {}).get("accounts") or []
    _al = next((x for x in accts if x.get("account") == "alice"), {})
    chk("/accounts shows alice's balance (>=1000 after the mint)",
        (_al.get("balance") or 0) >= 1000,
        [(x.get("account"), x.get("balance")) for x in accts])

    print("\n== 2) the page's /transfer body (section 1, custodial signing) ==")
    h0 = h()
    r = http(X1 + "/transfer", {"from": "alice", "addr": "bob",
                                "amount": 100, "remark": "ui-transfer"})
    chk("accepted (ok/txid/shape)", bool(r.get("ok")) and bool(r.get("txid"))
        and r.get("shape") in ("1in/2out", "2in/2out"), str(r)[:250])
    chk("block produced", mined(h0))

    print("\n== 3) the page's /cco stage 1 body (section 2, custodial => straight into the pool) ==")
    h0 = h()
    r = http(X1 + "/cco", {"account": "alice", "amount": 200, "dst": "x2"})
    chk("accepted and cco is a txid string (the page uses this to decide it is in the pool)",
        bool(r.get("ok")) and isinstance(r.get("cco"), str), str(r)[:250])
    chk("mode=pair (partial export)", r.get("mode") == "pair", r.get("mode"))
    chk("block produced", mined(h0))

    print("\n== 4) the page's /transfer/batch (atomic batch) ==")
    h0 = h()
    r = http(X1 + "/transfer/batch",
             {"from": "alice", "remark": "ui-batch",
              "to": [{"addr": "carol", "amount": 30},
                     {"addr": "dave", "amount": 40}]})
    chk("the whole batch is accepted (mode=batch / count=2)",
        bool(r.get("ok")) and r.get("mode") == "batch"
        and r.get("count") == 2, str(r)[:250])
    chk("both txs are in the same mempool",
        http(X1 + "/state").get("mempool") == 2,
        http(X1 + "/state").get("mempool"))
    chk("block produced", mined(h0))
    _bad = http(X1 + "/transfer/batch",
                {"from": "alice", "remark": "ui-bad",
                 "to": [{"addr": "bob", "amount": 5},
                        {"addr": "alice", "amount": 5}]})
    _bc = {}
    try:
        _bc = json.loads(_bad.get("body") or "{}")
    except (ValueError, TypeError):
        pass
    chk("atomic failure: the whole batch is rejected (SELF_TRANSFER)",
        _bc.get("code") == "SELF_TRANSFER", str(_bad)[:250])
    chk("atomic failure: 0 txs in the pool (no partial success)",
        http(X1 + "/state").get("mempool") == 0,
        http(X1 + "/state").get("mempool"))

    print("\n== 5) self-held /cco in two stages (the field shapes the page pending-plan area uses) ==")
    a = http(X1 + "/authorize", {"op": "mint", "chain_id": "x1", "amount": 1000})
    wait_auth(a)
    r = http(X1 + "/submit", {"signer": "alice", "remark": "mint-self", "ins": [],
                              "outs": [{"amount": 1000, "to": ADDR, "dst": "x1"}],
                              "auth": a})
    chk("mint to a self-held public-key address", bool(r.get("ok")), str(r)[:250])
    h0 = h(); chk("block produced", mined(h0))
    p1 = http(X1 + "/cco", {"account": ADDR, "amount": 300, "dst": "x2"})
    chk("stage 1 returns a pending plan (cco is an object and the payload is 64B)",
        isinstance(p1.get("cco"), dict)
        and len(bytes.fromhex(p1["cco"]["payload"])) == 64, str(p1)[:250])
    chk("the split needs no signature (unsigned:true)",
        isinstance(p1.get("split"), dict) and p1["split"].get("unsigned") is True)
    _tx = Transaction.from_json(p1["cco"]["tx"])
    _tx.inputs[0].sign(PRIV, _tx)
    sig = _tx.inputs[0].permit.hex()
    body = {"cco": p1["cco"]["tx"], "split": p1["split"]["tx"],
            "signature": sig, "pair_id": p1["pair_id"]}
    h1 = h()
    p2 = http(X1 + "/cco", body)
    chk("stage 2 accepted (the same bare tx JSON the page sends)", bool(p2.get("ok")), str(p2)[:300])
    chk("mode=pair and pair_id matches",
        p2.get("mode") == "pair" and p2.get("pair_id") == p1["pair_id"],
        str(p2)[:200])
    _k2 = set(p2 or {})
    chk("stage 2 returns 7 keys shaped like stage 1",
        _k2 == {"ok", "mode", "pair_id", "split", "cco", "amount", "dst"},
        "actual " + str(sorted(_k2)))
    chk("amount/dst echoed by stage 2 match stage 1",
        p2.get("amount") == p1.get("amount") and p2.get("dst") == p1.get("dst"),
        f"{p2.get('amount')}/{p2.get('dst')} vs {p1.get('amount')}/{p1.get('dst')}")
    chk("block produced", mined(h1))

    print("\n== 5b) section 3 to a payee that already has a balance (/transfer merges in[1] automatically) ==")
    h0 = h()
    r = http(X1 + "/transfer", {"from": "alice", "addr": "bob",
                                "amount": 10, "remark": "ui-merge"})
    chk("accepted even with an existing balance; in[1] is filled in => 2in/2out",
        bool(r.get("ok")) and r.get("shape") == "2in/2out", str(r)[:250])
    chk("block produced", mined(h0))

    print("\n== 5c) the page's burn body (section 4) ==")
    st = http(X1 + "/state")
    bobu = [u for u in (st.get("utxos") or []) if u.get("addr") == "bob"]
    amt = bobu[0]["amount"] if bobu else 0
    chk("bob holds 1 UTXO", len(bobu) == 1 and amt > 0, bobu)
    if not bobu:
        print("\n== result: %d passed / %d failed ==" % (_PASS, _FAIL))
        return 1
    h0 = h()
    a = http(X1 + "/authorize", {"op": "burn", "chain_id": "x1", "amount": amt})
    wait_auth(a)
    r = http(X1 + "/submit",
             {"signer": "bob", "remark": "burn",
              "ins": [{"ref": bobu[0]["txid"], "index": bobu[0]["index"],
                       "src": "x1"}],
              "outs": [], "auth": a})
    chk("4) the burn is accepted", bool(r.get("ok")), str(r)[:300])
    chk("block produced", mined(h0))

    print("\n== 6) end-of-block invariants ==")
    st = http(X1 + "/state")
    us = st.get("utxos") or []
    by = {}
    for u in us:
        by.setdefault(u.get("addr"), []).append(u)
    chk("each address holds <=1 in-chain UTXO",
        all(len([x for x in v if x.get("dst") == st.get("chain_id")]) <= 1
            for v in by.values()),
        {k: len(v) for k, v in by.items()})

    print("\n== 7) the remaining page features ==")
    a = http(X1 + "/authorize", {"op": "mint", "chain_id": "x1", "amount": 100})
    wait_auth(a)
    r = http(X1 + "/submit", {"signer": "alice", "remark": "mint", "ins": [],
                              "outs": [{"amount": 100, "to": "erin", "dst": "x1"}],
                              "auth": a})
    chk("4) issue to a custom recipient erin (toText)", bool(r.get("ok")), str(r)[:250])
    h0 = h(); chk("block produced", mined(h0))

    r = http(X1 + "/cco", {"account": "erin", "amount": 100, "dst": "x2"})
    chk("2) full export => mode=single",
        bool(r.get("ok")) and r.get("mode") == "single", str(r)[:250])
    h0 = h(); chk("block produced", mined(h0))

    h0 = h()
    r = http(X1 + "/transfer/batch",
             {"from": "alice", "remark": "ui-one",
              "to": [{"addr": "frank", "amount": 10}]})
    chk("3) single-address batch count=1",
        bool(r.get("ok")) and r.get("count") == 1, str(r)[:250])
    chk("block produced", mined(h0))

    h0 = h()
    r = http(X1 + "/transfer/batch",
             {"from": "alice", "remark": "ui-three",
              "to": [{"addr": "grace", "amount": 10},
                     {"addr": "heidi", "amount": 20},
                     {"addr": "ivan", "amount": 30}]})
    chk("3) three-payee batch count=3",
        bool(r.get("ok")) and r.get("count") == 3, str(r)[:250])
    chk("3 txs are in the same mempool", http(X1 + "/state").get("mempool") == 3,
        http(X1 + "/state").get("mempool"))
    chk("block produced", mined(h0))

    _ov = http(X1 + "/transfer/batch",
               {"from": "alice", "remark": "ui-over",
                "to": [{"addr": "judy", "amount": 999999}]})
    _oc = {}
    try:
        _oc = json.loads(_ov.get("body") or "{}")
    except (ValueError, TypeError):
        pass
    chk("3) over balance => the whole batch is rejected (INSUFFICIENT)",
        _oc.get("code") == "INSUFFICIENT", str(_ov)[:250])
    chk("3) 0 txs in the pool after the over-balance attempt", http(X1 + "/state").get("mempool") == 0,
        http(X1 + "/state").get("mempool"))

    h0 = h()
    r = http(X1 + "/transfer", {"from": "alice", "addr": ADDR,
                                "amount": 5, "remark": "ui-pubkey"})
    chk("1) transfer to a 65B public-key address (in[1] merged automatically => 2in/2out)",
        bool(r.get("ok")) and r.get("shape") == "2in/2out", str(r)[:250])
    chk("block produced", mined(h0))

    st = http(X1 + "/state")
    chk("/state contains blocks/utxos/accounts/storage",
        all(k in st for k in ("blocks", "utxos", "accounts", "storage")))
    chk("/utxos?addr=alice is readable",
        isinstance(http(X1 + "/utxos?addr=alice").get("utxos"), list))
    _bl = http(X1 + "/blocks")
    chk("/blocks is readable",
        _bl is not None and not (isinstance(_bl, dict) and _bl.get("error")))
    chk("/accounts?account=alice&history=5 is readable",
        isinstance((http(X1 + "/accounts?account=alice&history=5") or {})
                   .get("accounts"), list))

    _sy = http(X1 + "/sync", {})
    chk("the top 'sync cross-chain inputs from y' (/sync)",
        _sy.get("ok") is True or not _sy.get("error"), str(_sy)[:200])
    _rg = http(X1 + "/register", {})
    chk("the top 'register this chain addresses with y' (/register)",
        not _rg.get("error"), str(_rg)[:200])

    print("\n== 8) page section 5: simulate an offline transaction (ticket v2) ==")
    _oa = http(X1 + "/offline/accounts")
    _on = http(X1 + "/accounts")
    chk("online / offline balance views are distinguishable (offline_only:true)",
        isinstance(_on.get("accounts"), list)
        and isinstance(_oa.get("accounts"), list)
        and all(x.get("offline_only") is True for x in _oa["accounts"]),
        {"online": len(_on.get("accounts") or []),
         "offline": len(_oa.get("accounts") or [])})
    chk("5) step 0: GET /offline/accounts is readable",
        isinstance(_oa.get("accounts"), list)
        and isinstance(_oa.get("pending_issue"), list), str(_oa)[:200])

    _q = http(X1 + "/quote", {"to": "bob", "amount": 100,
                              "remark": "ui-offline"})
    chk("⑤ ① POST /quote ⇒ nonce/b_id/b_sig",
        bool(_q.get("nonce")) and bool(_q.get("b_id"))
        and bool(_q.get("b_sig")), str(_q)[:250])

    _v = http(X1 + "/quote/verify",
              {"quote": _q, "expect_addr": "bob", "expect_amount": 100,
               "payer": "alice"})
    _vc = {}
    try:
        _vc = json.loads(_v.get("body") or "{}")
    except (ValueError, TypeError):
        pass
    chk("5) step 2: POST /quote/verify gives a clear verdict (verified, or rejected because it is not pinned)",
        _v.get("verified") is True
        or _vc.get("code") == "TRUST_ANCHOR_MISSING", str(_v)[:250])

    _acc = http(X1 + "/accounts?account=alice")
    if not (((_acc.get("accounts") or [{}])[0] or {}).get("balance")):
        _a8 = http(X1 + "/authorize",
                   {"op": "mint", "chain_id": "x1", "amount": 1000})
        wait_auth(_a8)
        http(X1 + "/submit",
             {"signer": "alice", "remark": "offline-prepare", "ins": [],
              "outs": [{"amount": 1000, "to": "alice", "dst": "x1"}],
              "auth": _a8})
        _h8 = h()
        chk("5) setup: the payer issues 1000 and a block is produced", mined(_h8))
    _h8 = h()
    _ab = http(X1 + "/accounts?account=bob")
    _bob_before = (((_ab.get("accounts") or [{}])[0] or {}).get("balance") or 0)
    _t8 = http(X1 + "/transfer",
               {"from": "alice", "addr": "bob", "amount": 100,
                "offline": True, "remark": "ui-offline"})
    _d8 = _t8.get("decls") or []
    chk("5) step 3: POST /transfer {offline:true} signs the ticket into the pool",
        bool(_t8.get("ok")) and bool(_t8.get("txid")), str(_t8)[:250])
    chk("5) step 3 returns transferable decls (with sigma_A / sigma_B / nonce)",
        len(_d8) == 1
        and all(k in _d8[0] for k in ("signature", "b_sig", "nonce",
                                      "from_id", "b_id")), str(_d8)[:300])
    chk("5) step 4: block produced", mined(_h8))
    _acc2 = http(X1 + "/accounts?account=bob")
    _bob = ((_acc2.get("accounts") or [{}])[0] or {})
    chk("5) step 4: bob receives +100 and holds 1 coin",
        _bob.get("balance") == _bob_before + 100
        and _bob.get("utxo_count") == 1,
        {"before": _bob_before, "after": _bob.get("balance"),
         "count": _bob.get("utxo_count")})

    _rp = http(X1 + "/transfer", {"decls": _d8})
    _rc = {}
    try:
        _rc = json.loads(_rp.get("body") or "{}")
    except (ValueError, TypeError):
        pass
    chk("5) step 5: replaying the same ticket => DECL_REPLAY",
        _rc.get("code") == "DECL_REPLAY", str(_rp)[:250])

    _ymd_ok = time.strftime("%Y%m%d", time.gmtime(time.time() + 30 * 86400))
    _is = http(X1 + "/offline/issue",
               {"handle": f"alice~{_ymd_ok}~90", "main": "alice",
                "expiry_height": h() + 100})
    chk("5) ops: POST /offline/issue => key_id / identity_priv / config_entry",
        all(k in _is for k in ("key_id", "identity_priv", "config_entry")),
        str(_is)[:250])
    _oa2 = http(X1 + "/offline/accounts")
    chk("5) ops: after issuance it appears in pending_issue",
        len(_oa2.get("pending_issue") or []) >= 1, str(_oa2)[:200])
    _rc2 = http(X1 + "/offline/reclaim", {"max_txs": 4})
    chk("5) ops: POST /offline/reclaim works",
        _rc2.get("ok") is True, str(_rc2)[:200])

    print("\n== result: %d passed / %d failed ==" % (_PASS, _FAIL))
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
