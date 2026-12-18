import json
import sys
import time
import urllib.request

X1 = "http://127.0.0.1:8401"
Y = "http://127.0.0.1:8400"


def http(url, obj=None, timeout=60):
    if obj is None:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode())
    req = urllib.request.Request(url, data=json.dumps(obj).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


fails = []


def chk(tag, cond, extra=""):
    print(("  [OK] " if cond else "  [XX] ") + tag + (f"   {extra}" if extra else ""))
    if not cond:
        fails.append(tag)


def wait_ready():
    for _ in range(120):
        try:
            if http(Y + "/healthz") and http(X1 + "/healthz"):
                return True
        except Exception:
            pass
        time.sleep(1)
    return False


def wait_onchain(leaf, timeout=40):
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = http(Y + "/auth?hash=" + leaf)
        if r.get("exists"):
            return r
        time.sleep(1)
    return r


def wait_y_header(h, timeout=120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = http(Y + "/header_by_hash?hash=" + h)
        if r.get("exists"):
            return r
        time.sleep(1)
    return r


def main():
    if not wait_ready():
        print("node not ready")
        return 1
    print("== 0) registration ==")
    for cid in ("x1", "x2", "x3"):
        u = {"x1": X1, "x2": "http://127.0.0.1:8402", "x3": "http://127.0.0.1:8403"}[cid]
        http(u + "/register", {})

    alice = http(X1 + "/state")["accounts"]["alice"]["pub"]

    print("== 1) issue mint 1000 (not yet on chain) ==")
    a1 = http(X1 + "/authorize", {"op": "mint", "chain_id": "x1", "amount": 1000})
    leaf1 = a1.get("leaf")
    chk("returns a leaf", bool(leaf1), str(a1.get("status")))
    chk("status is pending (not usable yet)", a1.get("status") == "pending", str(a1.get("status")))

    print("== 2) submitting before on-chain => no block may be produced (authorization gate) ==")
    _pooled = False
    try:
        r = http(X1 + "/submit", {"signer": "alice", "remark": "mint-tooearly", "ins": [],
                                  "auth": {"payload": a1["payload"]},
                                  "outs": [{"amount": 1000, "to": alice, "dst": "x1"}]})
        _pooled = bool(r.get("ok"))
        _code = r.get("code")
    except urllib.error.HTTPError as e:
        _b = json.loads(e.read() or b"{}")
        _code = _b.get("code") or ("HTTP%d" % e.code)
    if _pooled:
        m = http(X1 + "/mine", {})
        chk("pooled but not mined (authorization gate)", not m.get("mined"), str(m)[:80])
    else:
        chk("not on chain => submission rejected (authorization gate)", _code == "AUTH_NOT_ON_Y", str(_code))

    print("== 3) y seals a block (authorization promoted) => fetch SPV ==")
    http(Y + "/seal", {})
    q = wait_onchain(leaf1)
    chk("the authorization is on chain", q.get("exists"), str(q.get("status")))
    chk("carries two-level SPV", bool(q.get("siblings")) and bool(q.get("tree_y_siblings")),
        f"y_h={q.get('y_height')} idx={q.get('index')}")
    r = http(X1 + "/auth?hash=" + leaf1)
    chk("the x-side /auth proxy works", r.get("exists"))

    print("== 4) mining (the authorization gate fetches SPV automatically) ==")
    if not _pooled:
        _re = http(X1 + "/submit", {"signer": "alice", "remark": "mint-tooearly", "ins": [],
                                    "auth": {"payload": a1["payload"]},
                                    "outs": [{"amount": 1000, "to": alice, "dst": "x1"}]})
        chk("the resubmission succeeds after the authorization is promoted", _re.get("ok"), str(_re.get("error"))[:60])
    m = http(X1 + "/mine", {})
    chk("the mint is mined", m.get("mined"), f"h{m.get('height')}")
    acc = wait_y_header(m.get("hash", ""))
    chk("y accepts the mint block", acc.get("exists"), str(acc)[:80])
    st = http(X1 + "/state")
    chk("balance is 1000", st.get("balance") == 1000, str(st.get("balance")))

    print("== 5) burn 1000: issue => seal => mine ==")
    a2 = http(X1 + "/authorize", {"op": "burn", "chain_id": "x1", "amount": 1000})
    http(Y + "/seal", {})
    q2 = wait_onchain(a2.get("leaf"))
    chk("the burn authorization is on chain", q2.get("exists"))
    ut = http(X1 + "/utxos?owner=" + alice).get("utxos") or []
    chk("there is a spendable UTXO", len(ut) >= 1, str(len(ut)))
    u = [x for x in ut if x["amount"] == 1000][0]
    r = http(X1 + "/submit", {"signer": "alice", "remark": "burn-1000",
                              "ins": [{"ref": u["txid"], "index": u["index"], "src": "x1"}],
                              "auth": {"payload": a2["payload"]}, "outs": []})
    chk("the burn is pooled", r.get("ok"), str(r.get("error"))[:60])
    m2 = http(X1 + "/mine", {})
    chk("the burn is mined", m2.get("mined"), f"h{m2.get('height')}")
    acc2 = wait_y_header(m2.get("hash", ""))
    chk("y accepts the burn block", acc2.get("exists"), str(acc2)[:80])
    chk("the balance goes to zero", http(X1 + "/state").get("balance") == 0,
        str(http(X1 + "/state").get("balance")))

    print()
    print("PASS" if not fails else f"FAIL: {fails}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
