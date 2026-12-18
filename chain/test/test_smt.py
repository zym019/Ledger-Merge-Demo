#!/usr/bin/env python3
import copy
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import smt

_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  \u2713 " + name)
    else:
        _FAIL += 1
        print("  \u2717 " + name + (("\n      " + str(detail)) if detail else ""))


def rejects(fn, name):
    try:
        fn()
    except smt.SmtError:
        check(name, True)
        return True
    except Exception as e:
        check(name, False, f"raised a different exception {type(e).__name__}: {e}")
        return False
    check(name, False, "* it passed anyway")
    return False


def proof_from_store(store, root_hex, key):
    kh = smt.key_hash(key)
    levels, h = [], root_hex
    for d in range(smt.DEPTH):
        rec = store.get(h)
        if rec is None:
            return {"key": kh.hex(), "levels": levels, "tail": None}
        if rec["t"] == "leaf":
            return {"key": kh.hex(), "levels": levels, "tail": {"items": rec["items"]}}
        if rec["d"] != d:
            raise AssertionError(f"node depth {rec['d']} != level {d}")
        levels.append({"d": d, "bm": rec["bm"], "kids": list(rec["kids"])})
        i = smt._nib(kh, d)
        if not (rec["bm"] >> i) & 1:
            return {"key": kh.hex(), "levels": levels, "tail": None}
        h = rec["kids"][i]
    rec = store.get(h)
    return {"key": kh.hex(), "levels": levels,
            "tail": ({"items": rec["items"]} if rec else None)}


def main():
    rng = random.Random(20261121)

    print("\n[1] shape: empty / single key / delete")
    t = smt.Tree()
    check("1a empty root = 32 zero bytes", t.root == smt.EMPTY, t.root.hex()[:16])
    check("1b any key in an empty tree is absent", t.get("nope") is None)
    r1 = t.put("k1", "v1")
    kh1, vh1 = smt.key_hash("k1"), smt.value_hash("v1")
    want = smt.leaf_hash([(kh1, vh1)])
    for _d in range(smt.DEPTH - 1, -1, -1):
        _kids = [None] * 16
        _i = smt._nib(kh1, _d)
        _kids[_i] = want
        want = smt.branch_hash(_d, 1 << _i, _kids)
    check("1c single-key root = a 16-level chain of single children", r1 == want,
          f"{r1.hex()[:16]} vs {want.hex()[:16]}")
    t.put("k2", "v2")
    check("1d two keys => the root is a branch (not a leaf)", len(t.nodes()) >= 3, len(t.nodes()))
    t.delete("k1")
    t.delete("k2")
    check("1e delete everything => the root returns to 32 zeros", t.root == smt.EMPTY, t.root.hex()[:16])

    print("\n[2] determinism: the root does not depend on insertion order")
    keys = [(f"acct/{i:04d}", f"amt-{i}") for i in range(400)]
    a = smt.Tree()
    for k, v in keys:
        a.put(k, v)
    shuffled = keys[:]
    rng.shuffle(shuffled)
    b = smt.Tree()
    for k, v in shuffled:
        b.put(k, v)
    check("2a 400 keys in two orders => the same root", a.root == b.root, a.root.hex()[:16])
    c = smt.Tree()
    for k, v in keys:
        c.put(k, v)
    for k, _v in keys[:50]:
        c.delete(k)
    for k, v in keys[:50]:
        c.put(k, v)
    check("2b delete 50 and re-insert them => the root is restored", c.root == a.root,
          f"{c.root.hex()[:16]} vs {a.root.hex()[:16]}")

    print("\n[3] proofs: present / absent / various tamperings")
    store = a.nodes()
    root = a.root_hex
    p = a.prove("acct/0042")
    got = smt.verify(root, p)
    check("3a present: exists and the value hash matches",
          got["exists"] and got["value"] == smt.value_hash("amt-42"))
    pn = a.prove("acct/9999")
    check("3b absent: exists=False", not smt.verify(root, pn)["exists"])
    check("3c an absence proof has at most 16 levels", len(pn["levels"]) <= smt.DEPTH, len(pn["levels"]))

    bad = copy.deepcopy(p)
    bad["tail"]["items"][0][1] = smt.value_hash("amt-999").hex()
    rejects(lambda: smt.verify(root, bad), "3d tampering with the value hash in a bucket => rejected")
    bad = copy.deepcopy(p)
    i0 = next(i for i, k in enumerate(bad["levels"][0]["kids"]) if k)
    bad["levels"][0]["kids"][i0] = ("ff" * 32) if bad["levels"][0]["kids"][i0] != "ff" * 32 else ("ee" * 32)
    rejects(lambda: smt.verify(root, bad), "3e tampering with a sibling hash => rejected")
    bad = copy.deepcopy(p)
    bad["levels"][0]["d"] = 1
    rejects(lambda: smt.verify(root, bad), "3f tampering with the depth => rejected (it must be contiguous from 0)")
    bad = copy.deepcopy(p)
    bad["levels"] = bad["levels"][1:]
    rejects(lambda: smt.verify(root, bad), "3g dropping the root level => rejected")
    bad = copy.deepcopy(p)
    bad["levels"][-1]["bm"] ^= 1
    rejects(lambda: smt.verify(root, bad), "3h tampering with the bitmap => rejected")
    bad = copy.deepcopy(p)
    bad["tail"]["items"].reverse()
    if len(bad["tail"]["items"]) > 1:
        rejects(lambda: smt.verify(root, bad), "3i out-of-order entries in a bucket => rejected")
    else:
        check("3i out-of-order in a bucket (single-element bucket, skipped)", True)

    print("\n[4] stateless advance: apply tracks the in-memory tree step by step")
    live = smt.Tree()
    for k, v in keys[:120]:
        live.put(k, v)
    hstore, hroot = live.nodes(), live.root_hex

    ok_steps = 0
    for step in range(160):
        if rng.random() < 0.35:
            k = rng.choice(keys[:160])[0]
            want, act = None, "del"
            exp = live.delete(k)
        else:
            k, v = rng.choice(keys[:160])
            want, act = v, "put"
            exp = live.put(k, want)
        pf = proof_from_store(hstore, hroot, k)
        res = smt.apply(hroot, pf, want)
        if res["root"] != exp.hex():
            check(f"4a step {step} ({act} {k}) root mismatch", False,
                  f"{res['root'][:16]} != {exp.hex()[:16]}")
            break
        hstore, hroot = live.nodes(), res["root"]
        ok_steps += 1
    check("4a the root matches at each of the 160 put/del steps", ok_steps == 160, f"only {ok_steps} steps")
    check("4b the final root matches the in-memory tree", hroot == live.root_hex,
          f"{hroot[:16]} vs {live.root_hex[:16]}")

    sample = [k for k, _ in keys[:160] if live.get(k) is not None][:20]
    good = 0
    for k in sample:
        pf2 = proof_from_store(hstore, hroot, k)
        v = smt.verify(hroot, pf2)
        if v["exists"] and v["value"] == live.get(k):
            good += 1
    check("4c the host proves from the node store alone; all 20 samples pass", good == len(sample),
          f"{good}/{len(sample)}")

    print("\n[5] deleting everything / adding keys")
    d = smt.Tree()
    for k, v in keys[:8]:
        d.put(k, v)
    d2 = smt.Tree()
    for k, v in keys[:8]:
        d2.put(k, v)
    hst, hr = d2.nodes(), d2.root_hex
    ok = True
    for k, _v in keys[:8]:
        pf = proof_from_store(hst, hr, k)
        res = smt.apply(hr, pf, None)
        hr = res["root"]
        d.delete(k)
        if hr != d.root.hex():
            ok = False
            check("5a the root after each deletion matches the in-memory tree", False, f"diverged at {k}")
            break
        hst = d.nodes()
    if ok:
        check("5a the root after each deletion matches the in-memory tree", True)
    check("5b delete everything => the root returns to 32 zeros", hr == smt.EMPTY.hex(), hr[:16])

    e = smt.Tree()
    e.put("prefix-A", "1")
    est, er = e.nodes(), e.root_hex
    pf = proof_from_store(est, er, "prefix-B")
    res = smt.apply(er, pf, "2")
    e.put("prefix-B", "2")
    check("5c the root after adding a key matches the in-memory tree", res["root"] == e.root.hex(),
          f"{res['root'][:16]} vs {e.root.hex()[:16]}")
    est = e.nodes()
    pf2 = proof_from_store(est, res["root"], "prefix-B")
    check("5d the added key can be proven", smt.verify(res["root"], pf2)["exists"])

    print("\n[6] bucket leaves (64-bit prefix collisions) keep every key")
    it = sorted([(smt.key_hash("x"), smt.value_hash("1")),
                 (smt.key_hash("y"), smt.value_hash("2"))], key=lambda kv: kv[0])
    h = smt.leaf_hash(it)
    check("6a the bucket hash ignores order (sorted internally)",
          h == smt.leaf_hash(list(reversed(it))))
    try:
        smt.leaf_hash([])
        check("6b an empty bucket is rejected", False)
    except smt.SmtError:
        check("6b an empty bucket is rejected", True)

    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
