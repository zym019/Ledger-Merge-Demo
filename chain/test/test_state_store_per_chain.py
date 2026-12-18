import os
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))

from enclave_core import StateStore

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name
          + (("  ← " + detail) if detail else ""))
    return ok


def main():
    root = tempfile.mkdtemp(prefix="tee_store_")
    st = StateStore(root)

    print("\nA filenames: by (member, chain)")
    st.append_delta("t1", "x1", b"d-x1")
    st.append_delta("t1", "x2", b"d-x2")
    names = sorted(os.listdir(root))
    check("A1 one WAL per chain (not state_t1.wal)",
          names == ["state_t1_x1.wal", "state_t1_x2.wal"], str(names))
    check("A2 snapshot_path/wal_path carry the exact chain name",
          st.snapshot_path("t1", "x1").endswith("state_t1_x1.sealed")
          and st.wal_path("t1", "x2").endswith("state_t1_x2.wal"))

    print("\nB committing a snapshot for one chain => only that chain WAL is cleared (**core**)")
    st.commit_snapshot("t1", "x1", b"SN-x1", drop_wal=True)
    snap1, d1 = st.load("t1", "x1")
    check("B1 x1 loads = snapshot + 0 deltas",
          snap1 == b"SN-x1" and d1 == [], f"{snap1!r} / {d1!r}")
    snap2, d2 = st.load("t1", "x2")
    check("B2 x2 WAL **is not wrongly cleared**", snap2 is None and d2 == [b"d-x2"],
          f"{snap2!r} / {d2!r}")

    print("\nC different members do not affect each other")
    st.append_delta("t2", "x1", b"m2-x1")
    _, a = st.load("t1", "x1")
    _, b = st.load("t2", "x1")
    check("C1 t1/t2 are independent", len(a) == 0 and b == [b"m2-x1"],
          f"{a!r} / {b!r}")

    print("\nD a truncated tail record (crash) is discarded, complete records are kept")
    with open(st.wal_path("t1", "x3"), "ab") as f:
        f.write(b"\x00\x00\x00")
        f.write(b"half")
    st2 = StateStore(tempfile.mkdtemp(prefix="tee_store2_"))
    st2.append_delta("t1", "x3", b"good")
    with open(st2.wal_path("t1", "x3"), "ab") as f:
        f.write(b"\x00\x00\x00")
        f.write(b"half")
    _, d3 = st2.load("t1", "x3")
    check("D1 only complete records are kept", d3 == [b"good"], f"{d3!r}")

    print("\nE clear only touches this chain")
    st.clear("t1", "x2")
    _, e2 = st.load("t1", "x2")
    snap1b, _ = st.load("t1", "x1")
    check("E1 after clearing x2 it is empty and x1 is still there", e2 == [] and snap1b == b"SN-x1",
          f"{e2!r} / {snap1b!r}")

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: " + "; ".join(FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())
