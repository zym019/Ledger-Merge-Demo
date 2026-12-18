#!/usr/bin/env python3
import sys

sys.path.insert(0, ".")

from model import (OFFLINE_SEP, offline_addr_shape, recipient_from_json,
                   recipient_to_json)
from chain import (OFFLINE_N_MAX, offline_addr_of, parse_offline_addr,
                   _expiry_ms_of_ymd)
from identity_bls import split_key_id

P = F = 0


def check(ok, label, detail=""):
    global P, F
    if ok:
        P += 1
        print("  ✓ %s" % label)
    else:
        F += 1
        print("  ✗ %s  %s" % (label, detail))


def raises(fn, *a, **kw):
    try:
        fn(*a, **kw)
        return False
    except Exception:
        return True


print("== 1) new format: generate / parse / round-trip ==")
a = offline_addr_of("bob", "20270204", 90)
check(a == "bob~20270204~90", "offline_addr_of → %r" % a)
p = parse_offline_addr(a)
check(p is not None and p["main"] == "bob" and p["time_ymd"] == "20270204" and p["n_days"] == 90,
      "parse yields main / time_ymd / n_days", str(p and {k: p[k] for k in ("main", "time_ymd", "n_days")}))
check(p["key_id"] == a, "key_id = the whole address (the address is the key)")
check((p["sweep_ms"] - p["expiry_ms"]) // 86400000 == 90, "sweep - expiry = N days")

print("\n== 2) the old format is cut off (no historical data, no dual read) ==")
old = "bob-off-" + "20270204-90"
check(parse_offline_addr(old) is None, "an old `-off-` address is no longer a pool (-> None)")
check(offline_addr_of("bob", "20270204", 90) != old, "generation only produces the new format")
a_dash = offline_addr_of("bob-off-x", "20270204", 90)
check(a_dash == "bob-off-x~20270204~90", "main may contain `-off-` (%r)" % a_dash)
check(parse_offline_addr(a_dash)["main"] == "bob-off-x", "a main containing `-off-` parses back correctly")

print("\n== 3) `~` is reserved: a userId containing `~` must be rejected ==")
check(recipient_from_json(a) == a.encode(), "a valid offline address works as a recipient")
check(offline_addr_shape(a) == ("bob", "20270204", 90), "offline_addr_shape returns a triple")
for bad in ("bob~x", "bob~", "~bob", "bob~2027020~90", "bob~20270204~", "bob~20270204~90~1"):
    check(raises(recipient_from_json, bad), "recipient_from_json rejects %r" % bad)
check(raises(offline_addr_of, "bob~x", "20270204", 90), "offline_addr_of rejects a main containing `~`")
check(recipient_to_json(recipient_from_json(a)) == a, "bytes <-> str round-trips unchanged")

print("\n== 4) no ambiguity with the `subject-YYYYMMDD` period suffix ==")
sub, ymd, err = split_key_id(a)
check((sub, ymd, err) == (a, None, None), "split_key_id(offline address) does not treat the tail as a date suffix", str((sub, ymd, err)))
sub2, ymd2, err2 = split_key_id("bob~20270204~3650")
check((sub2, ymd2, err2) == ("bob~20270204~3650", None, None), "N=3650 (4 digits) is equally unambiguous")
sub3, ymd3, _ = split_key_id("bob-20271231")
check((sub3, ymd3) == ("bob", "20271231"), "the -YYYYMMDD rule for ordinary key_ids is unaffected")

print("\n== 5) the boundaries still fail closed ==")
for bad_addr, why in (
    ("bob~20270204", "missing N"),
    ("bob~20270204~0", "N=0"),
    ("bob~20270204~%d" % (OFFLINE_N_MAX + 1), "N above the cap"),
    ("bob~20270230~90", "February 30"),
    ("123~20270204~90", "main starts with a digit"),
    ("~20270204~90", "main is empty"),
    ("bob~~90", "missing date"),
):
    check(parse_offline_addr(bad_addr) is None, "parse rejects %-22r (%s)" % (bad_addr, why))

for kw, why in (
    ({"main": ""}, "main is empty"),
    ({"main": "123abc"}, "main starts with a digit"),
    ({"n_days": 0}, "N=0"),
    ({"n_days": OFFLINE_N_MAX + 1}, "N above the cap"),
    ({"time_ymd": "20270230"}, "February 30"),
    ({"time_ymd": "2027-02-04"}, "the date is not 8 digits"),
):
    args = dict(main="bob", time_ymd="20270204", n_days=90)
    args.update(kw)
    check(raises(offline_addr_of, **args), "offline_addr_of rejects %s" % why)

print("\n== 6) two pools that are not equivalent: same main, different N ==")
a1 = offline_addr_of("bob", "20270204", 30)
a2 = offline_addr_of("bob", "20270204", 90)
check(a1 != a2, "different N => different address (a new N is a new key)")
check(parse_offline_addr(a1)["expiry_ms"] == parse_offline_addr(a2)["expiry_ms"],
      "the stop-signing time depends only on the date (both share the same expiry)")
check(parse_offline_addr(a1)["sweep_ms"] < parse_offline_addr(a2)["sweep_ms"],
      "the sweep time follows N (a smaller N sweeps first)")

print("\nresult: %d passed / %d failed" % (P, F))
sys.exit(0 if F == 0 else 1)
