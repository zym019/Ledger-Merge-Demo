#!/usr/bin/env python3
import ast
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
CHAIN_PY = os.path.join(CHAIN_DIR, "chain.py")
sys.path.insert(0, CHAIN_DIR)
sys.path.insert(0, HERE)

ALIAS = {
    "blocks": "n_blocks",
    "total_supply": "supply",
    "mempool_since": "since",
    "_pending_cco": "pending_cco",
    "_tx_group_of": "cco_pairs",
    "_tx_group_seq": "pair_seq",
    "_tx_group_need": "pair_need",
}

EXEMPT = {
    "_bls_ok": "BLS verification cache: a rollback cannot affect correctness; a hit is equivalent",
    "_quote_ok": "quote signature cache: same as above",
    "auth_spv": "SPV witness cache for the authorization on the y chain: append-only, a re-proof after a rollback overwrites it",
    "_auth_on_y_ok": "positive cache of 'already on the y chain': it states a **fact about y** (not affected by this chain"
                     "rollback), and caches only presence, never absence => still true after a rollback, nothing to undo",
    "synced": "peer sync flag: network-side state, unrelated to the ledger",
    "src_headers": "source-chain header chain cache: append-only (headers are immutable), a rollback needs no undo",
    "_pushed": "cross-chain push cursor: moves forward only (what was pushed cannot be taken back)",
    "_prove_fails": "proof failure counter: drives the fail-stop decision; a stopped chain is terminal",
    "_gen_witness": "block witness cache: explicitly popped in the except branches of _pack_block (asserted statically below)",
}

SCALAR_KEYS = {"balance", "next_idx", "supply", "since", "n_blocks"}

_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  \u2713 " + name)
    else:
        _FAIL += 1
        print("  \u2717 " + name + (("\n      " + str(detail)) if detail else ""))


def _mutable_attrs(tree):
    cls = next(n for n in ast.walk(tree)
               if isinstance(n, ast.ClassDef) and n.name == "XChain")
    init = next(b for b in cls.body
                if isinstance(b, ast.FunctionDef) and b.name == "__init__")
    out = []
    for st in ast.walk(init):
        if not isinstance(st, ast.Assign) or len(st.targets) != 1:
            continue
        tgt = st.targets[0]
        if not (isinstance(tgt, ast.Attribute)
                and isinstance(tgt.value, ast.Name) and tgt.value.id == "self"):
            continue
        v = st.value
        kind = None
        if isinstance(v, ast.Dict):
            kind = "dict"
        elif isinstance(v, (ast.List, ast.ListComp)):
            kind = "list"
        elif isinstance(v, ast.Set):
            kind = "set"
        elif isinstance(v, ast.Call):
            fn = getattr(v.func, "id", None) or getattr(v.func, "attr", None)
            kind = {"dict": "dict", "defaultdict": "dict",
                    "OrderedDict": "dict", "set": "set",
                    "frozenset": "set", "list": "list"}.get(fn)
        if kind:
            out.append((tgt.attr, kind, st.lineno))
    return out


def _snapshot_keys(tree):
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.FunctionDef) and n.name == "_snapshot_state")
    keys = set()
    for st in ast.walk(fn):
        if isinstance(st, ast.Return) and isinstance(st.value, ast.Dict):
            for k in st.value.keys:
                if isinstance(k, ast.Constant):
                    keys.add(k.value)
    return keys


def main():
    src = io.open(CHAIN_PY, encoding="utf-8").read()
    tree = ast.parse(src)
    attrs = _mutable_attrs(tree)
    keys = _snapshot_keys(tree)

    print(f"\n[1] coverage: {len(attrs)} mutable containers in __init__ vs {len(keys)} snapshot keys")
    _missing = []
    for nm, kind, ln in attrs:
        if nm in EXEMPT:
            continue
        want = ALIAS.get(nm, nm)
        if want not in keys:
            _missing.append(f"L{ln} self.{nm} ({kind}) should map to snapshot key {want!r}")
    check(f"every piece of ledger state is covered by the snapshot ({len(attrs) - len(EXEMPT)} items)",
          not _missing, _missing)

    print("\n[2] the exemption list must not rot (every name must still exist)")
    _names = {nm for nm, _k, _l in attrs}
    _stale = [n for n in EXEMPT if n not in _names]
    check("every name in the exemption table still exists", not _stale,
          [f"{n} is no longer in __init__, please drop it from EXEMPT" for n in _stale])

    print("\n[3] the snapshot must have no orphan keys")
    _rev = {ALIAS.get(n, n): n for n, _k, _l in attrs}
    _orphan = [k for k in keys if k not in _rev and k not in SCALAR_KEYS]
    check("no orphan keys", not _orphan, _orphan)

    print("\n[4] `_gen_witness` really is cleaned up in the block-failure branches")
    _pk = src[src.index("def _pack_block"):]
    _pk = _pk[: _pk.index("\n    def ", 10)]
    _n_pop = _pk.count("_gen_witness.pop")
    check("the failure branches of _pack_block call _gen_witness.pop", _n_pop >= 2,
          f"found {_n_pop} sites (one for execution failure, one for persist failure)")

    print("\n[5] snapshot round trip: after tampering with ledger state _restore_state restores it completely")
    import copy
    import shutil
    import tempfile
    try:
        import test_offline_only as TO
        _tmp = tempfile.mkdtemp(prefix="snapcov_")
        c = TO.make_chain(os.path.join(_tmp, "c"))
        TO.seed(c, [(b"alice", 1000), (b"bob", 500)])
        _snap = c._snapshot_state()
        _want = {
            "utxos": dict(c.utxos), "spent": set(c.spent),
            "mempool": list(c.mempool), "balance": c.balance,
            "next_idx": c.next_idx, "n_blocks": len(c.blocks),
        }
        c.utxos.clear()
        c.spent.clear()
        c.mempool.clear()
        c.balance = -1
        c.next_idx = 0
        c.blocks.append("__fake__")
        c._restore_state(_snap)
        check("utxos restored", c.utxos == _want["utxos"], len(c.utxos))
        check("spent restored", c.spent == _want["spent"], len(c.spent))
        check("mempool restored", c.mempool == _want["mempool"], len(c.mempool))
        check("balance restored", c.balance == _want["balance"], c.balance)
        check("next_idx restored", c.next_idx == _want["next_idx"], c.next_idx)
        check("block count restored", len(c.blocks) == _want["n_blocks"], len(c.blocks))
        shutil.rmtree(_tmp, ignore_errors=True)
    except Exception as e:
        check("the snapshot round-trip case runs", False, f"{type(e).__name__}: {e}")

    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
