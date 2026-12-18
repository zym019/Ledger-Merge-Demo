#!/usr/bin/env python3
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import keyfile as KF

_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  [ ok ] {name}")
    else:
        _FAIL += 1
        print(f"  [FAIL] {name}  ← {detail}")


def main():
    d = tempfile.mkdtemp(prefix="kf_salt_")
    try:
        raised, msg = False, ""
        try:
            KF.load_or_create(d, "x1", with_bal=True)
        except ValueError as e:
            raised, msg = True, str(e)
        check("1a a missing salt => ValueError", raised, msg[:120])
        check("1b the error names node.salt", "node.salt" in msg, msg[:160])
        check("1c no files are left on disk", os.listdir(d) == [], str(os.listdir(d)))

        salt = "ab" * 32
        r = KF.load_or_create(d, "x1", with_bal=True, cfg={"salt": salt})
        check("2a returns the salt from the config", r["node_salt"] == salt, str(r)[:120])
        check("2b bal_salt is derived (64 hex)",
              isinstance(r["bal_salt"], str) and len(r["bal_salt"]) == 64,
              str(r.get("bal_salt"))[:40])
        check("2c still nothing written to disk", os.listdir(d) == [], str(os.listdir(d)))

        r2 = KF.load_or_create(d, "x1", cfg={"node": {"salt": "cd" * 32}})
        check("3a the legacy node.salt form is accepted", r2["node_salt"] == "cd" * 32, str(r2)[:120])

        r3 = KF.load_or_create(d, "x1", with_bal=True, cfg={"salt": salt})
        check("4a the same salt => the same bal_salt", r3["bal_salt"] == r["bal_salt"])

        raised, bad = False, ""
        try:
            KF.load_or_create(d, "x1", with_bal=True, cfg={"salt": "00"})
        except ValueError as e:
            raised, bad = True, str(e)
        check("5a an invalid salt length => an error", raised, bad[:120])
    finally:
        shutil.rmtree(d, ignore_errors=True)

    print(f"\nresult: {_PASS} passed / {_FAIL} failed")
    return 0 if _FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
