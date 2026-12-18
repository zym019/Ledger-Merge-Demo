import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
ROOT = os.path.dirname(CHAIN_DIR)
sys.path.insert(0, CHAIN_DIR)

import config as C
from chain import (ChainError, XChain, _expiry_ms_of_ymd,
                   parse_offline_addr)

ADDR = "bob~20270204~90"
DAY = 86400000
P = parse_offline_addr(ADDR)
EXP0, SWP0, N = int(P["expiry_ms"]), int(P["sweep_ms"]), int(P["n_days"])
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def make_chain(tmp, accounts=None):
    os.makedirs(tmp, exist_ok=True)
    with open(os.path.join(ROOT, "config.x1.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["node"].update({"id": "x1", "port": 0, "host": "127.0.0.1",
                        "bind_host": "127.0.0.1",
                        "data_root": os.path.join(tmp, "data", "x1")})
    cfg["storage"]["root"] = os.path.join(tmp, "data")
    cfg["params"]["proof_mode"] = "zk"
    cfg["params"].update({"offline_max_amount": 0, "offline_min_balance": 0,
                          "offline_daily_limit": 0})
    cfg["params"]["offline_accounts"] = accounts or {}
    cfg.pop("genesis_bal_commit", None)
    path = os.path.join(tmp, "config.test.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    cc = C.load(path)
    c = XChain(cc, cc["chain_cfg"], log=lambda *_a: None)
    c._t0_ms = c.now_ms()
    return c


def entry(**kw):
    d = {"main": "bob", "expiry_height": 100000, "key_id": ADDR}
    d.update(kw)
    return {ADDR: d}


def rule(tmp, **kw):
    c = make_chain(tmp, entry(**kw))
    return c, c.offline_rule(ADDR)


def main():
    root = tempfile.mkdtemp(prefix="offovr_")
    print("offline override: two axes (expiry0=%d sweep0=%d N=%d days)" % (EXP0, SWP0, N))
    try:
        c0 = make_chain(os.path.join(root, "a0"), accounts={})
        r0 = c0.offline_rule(ADDR)
        check("A0 no override: expiry/sweep both come from the address, declared=False",
              r0["expiry_ms"] == EXP0 and r0["sweep_ms"] == SWP0
              and not r0["declared"])
        check("A0 fallback is strictly later than the signing stop (sweep0 = expiry0 + N)",
              SWP0 == EXP0 + N * DAY)

        _, r1 = rule(os.path.join(root, "a1"), expired="20270201")
        _e1 = _expiry_ms_of_ymd("20270201")
        check("A1 early deactivation takes effect (expiry tightened to expired)",
              r1["expiry_ms"] == _e1, "expiry=%d" % r1["expiry_ms"])
        check("A1 [*] fallback does not move earlier with it (still the address time+N)",
              r1["sweep_ms"] == SWP0, "sweep=%d" % r1["sweep_ms"])

        _, r2 = rule(os.path.join(root, "a2"), expired="20270310")
        check("A2 a later expired => no effect (the signing stop must not be relaxed)",
              r2["expiry_ms"] == EXP0 and r2["sweep_ms"] == SWP0)

        _, r3 = rule(os.path.join(root, "a3"), grace_days=120)
        check("A3 grace_days > N => fallback pushed later (extended)",
              r3["sweep_ms"] == EXP0 + 120 * DAY
              and r3["sweep_ms"] > SWP0, "sweep=%d" % r3["sweep_ms"])
        check("A3 extension does not change the signing stop", r3["expiry_ms"] == EXP0)

        _, r4 = rule(os.path.join(root, "a4"), grace_days=30)
        check("A4 [*] grace_days < N => no effect (fallback must not move earlier)",
              r4["sweep_ms"] == SWP0, "sweep=%d" % r4["sweep_ms"])

        _, r5 = rule(os.path.join(root, "a5"), expired="20270201",
                     grace_days=30)
        check("A5 [*] early deactivation + a short grace, the fallback is still >= the address time+N",
              r5["expiry_ms"] == _e1 and r5["sweep_ms"] >= SWP0)

        _, r6 = rule(os.path.join(root, "a6"), expired="20270201",
                     grace_days=120)
        check("A6 both axes combined: the signing stop tightens, the fallback extends from the original expiry0",
              r6["expiry_ms"] == _e1
              and r6["sweep_ms"] == max(SWP0, _e1 + 120 * DAY))

        for _bad, _tag in (("2027-02-01", "not YYYYMMDD"),
                           ("20270230", "invalid date"),
                           ("2027020x", "contains a non-digit")):
            try:
                make_chain(os.path.join(root, "b_" + _tag),
                           entry(expired=_bad))
                check("B1 an invalid expired in the override table (%s) => refuse to start" % _tag, False)
            except ChainError as e:
                check("B1 an invalid expired in the override table (%s) => refuse to start" % _tag,
                      getattr(e, "code", "") == "OFFLINE_ACCT_CFG",
                      getattr(e, "code", ""))
        try:
            make_chain(os.path.join(root, "b_grace"), entry(grace_days="abc"))
            check("B2 an invalid grace_days in the override table => refuse to start", False)
        except ChainError as e:
            check("B2 an invalid grace_days in the override table => refuse to start",
                  getattr(e, "code", "") == "OFFLINE_ACCT_CFG")

        c7 = make_chain(os.path.join(root, "c1"),
                        entry(expired="20270201", grace_days=120))
        _reg = c7.offline_accts.get(ADDR) or {}
        check("C1 [*] expired / grace_days stay in the registry (the override really took effect)",
              _reg.get("expired") == "20270201"
              and _reg.get("grace_days") == 120, repr(_reg.get("expired")))

        c8, r8 = rule(os.path.join(root, "c2"))
        check("C2 [*] no sweep-back one millisecond before sweep0 (strictly >)",
              not c8._offline_due(r8, "sweep", now_ms=SWP0)
              and c8._offline_due(r8, "sweep", now_ms=SWP0 + 1))
        check("C3 the signing stop is decided as >= expiry (paired with the > of sweep-back)",
              c8._offline_due(r8, "expiry", now_ms=EXP0)
              and not c8._offline_due(r8, "expiry", now_ms=EXP0 - 1))

        _base = make_chain(os.path.join(root, "c3b"), None) \
            .offline_rule("alice~20270501~90")
        _legacy = {"alice~20270501~90": {"main": "alice",
                                         "key_id": "alice~20270501~90",
                                         "expired": "20270201", "grace_days": 120}}
        c9 = make_chain(os.path.join(root, "c3"), _legacy)
        _lr = c9.offline_rule("alice~20270501~90")
        check("D1 override: sweep is not earlier than the address time+N (no early move)",
              _lr["sweep_ms"] >= int(_base["sweep_ms"]),
              "%d >= %d" % (_lr["sweep_ms"], int(_base["sweep_ms"])))
        check("D2 override: expiry only tightens (expired can only be earlier, never later)",
              _lr["expiry_ms"] <= int(_base["expiry_ms"]),
              "%d <= %d" % (_lr["expiry_ms"], int(_base["expiry_ms"])))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print("\npassed %d / failed %d" % (len(PASS), len(FAIL)))
    if FAIL:
        for f in FAIL:
            print("  FAIL: " + f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
