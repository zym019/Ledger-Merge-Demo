#!/usr/bin/env python3
import json
import sys
import time
import urllib.request

X1, X2 = "http://127.0.0.1:8401", "http://127.0.0.1:8402"
_PASS, _FAIL = 0, 0

def _timeout_scale():
    try:
        import json as _j, os as _o
        cfg = _o.path.join(_o.path.dirname(_o.getcwd()), "config.zkp.json")
        h = str(_j.load(open(cfg, encoding="utf-8")).get("hash") or "blake3").lower()
        return 4 if h in ("sha3-512",) else (2 if h in ("sha3-384",) else 1)
    except Exception:
        return 1
TIMEOUT_SCALE = _timeout_scale()


def http(url, obj=None, timeout=60):
    if obj is None:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read())
    body = json.dumps(obj).encode()
    req = urllib.request.Request(url, data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode()[:300]}


def chk(tag, cond, extra=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  \u2713 {tag}")
    else:
        _FAIL += 1
        print(f"  \u2717 {tag}" + (f"\n      {extra}" if extra else ""))


def wait(fn, timeout=45, step=1.0):
    timeout = timeout * TIMEOUT_SCALE
    _t0 = time.time()
    while time.time() - _t0 < timeout:
        try:
            _v = fn()
            if _v:
                return _v
        except Exception:
            pass
        time.sleep(step)
    return None


def mint(base, cid, amount, remark):
    a = http(base + "/authorize", {"op": "mint", "chain_id": cid,
                                   "amount": amount})
    if "payload" not in a:
        return {"error": f"authorize failed: {a}"}
    _leaf = a.get("leaf")
    _t0 = time.time()
    while time.time() - _t0 < 60:
        try:
            if (http(base + "/auth?hash=" + str(_leaf)) or {}).get("exists"):
                break
        except Exception:
            pass
        time.sleep(1)
    return http(base + "/submit", {
        "signer": "alice", "remark": remark, "ins": [],
        "outs": [{"amount": amount, "to": "alice"}], "auth": a})


def main():
    print("== 0) environment self-check ==")
    _s1 = http(X1 + "/state")
    _s2 = http(X2 + "/state")
    chk("x1 is online", "chain_id" in _s1, _s1)
    chk("x2 is online", "chain_id" in _s2, _s2)
    chk("x1 is an empty chain (h0)", _s1.get("height", -1) == 0, _s1.get("height"))
    chk("x2 is an empty chain (h0)", _s2.get("height", -1) == 0, _s2.get("height"))

    print("\n== 1) mint on both chains ==")
    _r = mint(X2, "x2", 500, "mint-x2")
    chk("the x2 mint is submitted", bool(_r.get("ok")), _r)
    _r = mint(X1, "x1", 1000, "mint-x1")
    chk("the x1 mint is submitted", bool(_r.get("ok")), _r)
    _ok = wait(lambda: http(X2 + "/state").get("height", 0) >= 1
               and http(X1 + "/state").get("height", 0) >= 1, 90)
    chk("both chains produce a block", bool(_ok))

    print("\n== 2) alice on x1 makes a CCO of 400 -> x2 ==")
    _b1 = http(X1 + "/state").get("height", 0)
    _c = http(X1 + "/cco", {"account": "alice", "amount": 400,
                            "dst": "x2", "to": "alice"})
    chk("x1 /cco accepts it (custodial co-signing)", bool(_c.get("ok")) and _c.get("mode") in
        ("pair", "single"), _c)
    print(f"     mode={_c.get('mode')} amount={_c.get('amount')} "
          f"change={_c.get('change')}")
    _h1 = wait(lambda: http(X1 + "/state").get("height", 0) > _b1, 90)
    chk("x1 produces the CCO block", bool(_h1))

    print("\n== 3) wait for x2 auto-import + auto-landing (no /submit needed) ==")
    def _landed():
        _st = http(X2 + "/state")
        _a = (http(X2 + "/accounts?account=alice").get("accounts") or [{}])[0]
        return (_a.get("balance") == 900
                and not any(u.get("chain_id") == "x1"
                            for u in (_st.get("utxos") or [])))
    _ok = wait(_landed, 120)
    chk("x2 has completed the CCI landing (balance 900, no cross-chain-form UTXO)", bool(_ok))

    print("\n== 4) auto-landing result: 1 coin at block end, balance 900 ==")
    _resp = http(X2 + "/accounts?account=alice")
    _acc = (_resp.get("accounts") or [{}])[0]
    chk("alice ends with exactly 1 coin", _acc.get("utxo_count") == 1,
        _acc.get("utxo_count"))
    chk("alice has 900 (500 + 400)", _acc.get("balance") == 900,
        _acc.get("balance"))
    chk("alice single=True", _acc.get("single") is True, _acc.get("single"))
    _hist = list(reversed(_acc.get("history") or []))
    _i_claim = next((i for i, x in enumerate(_hist)
                     if str(x.get("remark") or "").startswith("cci-claim:")), None)
    _i_cons = next((i for i, x in enumerate(_hist)
                    if str(x.get("remark") or "").startswith("consolidate:cci:")),
                   None)
    chk("two txs in one block: the auto-landing first, the consolidation after",
        _i_claim is not None and _i_cons is not None
        and _i_cons == _i_claim + 1
        and _hist[_i_claim].get("height") == _hist[_i_cons].get("height"),
        [(x.get("height"), x.get("remark")) for x in _hist])
    _st = http(X2 + "/state")
    chk("no cross-chain-form UTXO is left in the ledger",
        not any(u.get("chain_id") == "x1" for u in (_st.get("utxos") or [])),
        [u.get("chain_id") for u in (_st.get("utxos") or [])])

    return _report()


def _report():
    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
