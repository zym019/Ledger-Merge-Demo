#!/usr/bin/env python3
import os
import random
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
sys.path.insert(0, CHAIN_DIR)
sys.path.insert(0, HERE)

import test_offline_only as TO
from chain import ChainError, derive_user_priv
from model import Transaction, TxIn, TxOut, UTXO

A, B, Cc, D, E = b"alice", b"bob", b"carol", b"dave", b"erin"
USERS = [A, B, Cc, D, E]
_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
    else:
        _FAIL += 1
        print(f"  \u2717 {name}" + (f"\n      {detail}" if detail else ""))


def local_utxos(c):
    return [u for u in c.utxos.values() if c._is_local(u)]


def by_addr(c):
    g = {}
    for u in local_utxos(c):
        g.setdefault(bytes(u.addr), []).append(u)
    return g


def total_local(c):
    return sum(int(u.amount) for u in local_utxos(c))


def total_exported(c):
    return sum(int(o.amount)
               for b in c.blocks for t in b.txs for o in t.outputs
               if o.dst != c.chain_id)


def total_imported(c):
    _n = 0
    for b in c.blocks:
        for t in b.txs:
            if any(c._xin_src(i) for i in t.inputs):
                _n += sum(int(o.amount) for o in t.outputs
                          if o.dst == c.chain_id)
    return _n


def pay(c, frm, to, amount):
    _us = sorted((u for u in c.utxos.values()
                  if bytes(u.addr) == bytes(frm) and c._is_local(u)),
                 key=lambda u: int(u.amount))
    if not _us:
        return None
    u = _us[0]
    _in = int(u.amount)
    if amount <= 0 or amount > _in:
        return None
    outs = [TxOut(int(amount), bytes(to), c.chain_id)]
    if _in - int(amount) > 0:
        outs.append(TxOut(_in - int(amount), bytes(frm), c.chain_id))
    tx = Transaction([TxIn(u.txid, u.index, c.chain_id, frm)], outs, "stress", None,
                     chain_id=c.chain_id, ts=int(time.time() * 1000))
    tx.inputs[0].sign(derive_user_priv(c.user_master, frm.decode()), tx)
    return tx


def add_cross_utxo(c, to, amount):
    u = UTXO("x2", os.urandom(32), 0, int(amount), bytes(to), c.chain_id)
    u.slot = c.next_idx
    c.utxo_slots[u.key()] = c.next_idx
    c.next_idx += 1
    c.utxos[u.key()] = u
    return u


def cci_land(c, to, amount):
    u = add_cross_utxo(c, to, amount)
    return Transaction([TxIn(u.txid, 0, "x2", bytes(to))],
                       [TxOut(int(amount), bytes(to), c.chain_id)],
                       "stress-cci", None, chain_id=c.chain_id,
                       ts=int(time.time() * 1000))


def do_step(c, rng):
    op = rng.choices(["transfer", "cco_pair", "cco_single", "cci"],
                     weights=[5, 3, 2, 3])[0]
    try:
        if op == "transfer":
            _frm = rng.choice(USERS)
            _to = rng.choice([x for x in USERS if x != _frm])
            _us = [u for u in c.utxos.values()
                   if bytes(u.addr) == _frm and c._is_local(u)]
            if not _us:
                return False
            _amt = rng.randint(1, max(1, int(_us[0].amount) - 1)) \
                if int(_us[0].amount) > 1 else 1
            tx = pay(c, _frm, _to, _amt)
            if tx is None:
                return False
            c._submit(tx)
            return True

        if op == "cco_pair":
            _frm = rng.choice(USERS)
            _us = [u for u in c.utxos.values()
                   if bytes(u.addr) == _frm and c._is_local(u)]
            if not _us or int(_us[0].amount) < 3:
                return False
            _amt = rng.randint(1, int(_us[0].amount) - 1)
            plan = c.build_cco_plan(_frm.decode(), _amt, "x2")
            if plan.get("mode") != "pair":
                return False
            _cc = Transaction.from_json(plan["cco"]["tx"])
            _cc.inputs[0].sign(derive_user_priv(c.user_master, _frm.decode()), _cc)
            c.submit_cco_plan(plan["split"]["tx"], plan["cco"]["tx"],
                              _cc.inputs[0].permit.hex(),
                              pair_id=plan["pair_id"])
            return True

        if op == "cco_single":
            _frm = rng.choice(USERS)
            _us = [u for u in c.utxos.values()
                   if bytes(u.addr) == _frm and c._is_local(u)]
            if not _us:
                return False
            _amt = int(_us[0].amount)
            plan = c.build_cco_plan(_frm.decode(), _amt, "x2")
            if plan.get("mode") != "single":
                return False
            _cc = Transaction.from_json(plan["cco"]["tx"])
            _cc.inputs[0].sign(derive_user_priv(c.user_master, _frm.decode()), _cc)
            c.submit_cco_plan(None, plan["cco"]["tx"],
                              _cc.inputs[0].permit.hex(),
                              pair_id=plan["pair_id"])
            return True

        _to = rng.choice(USERS)
        _amt = rng.randint(1, 500)
        c._submit(cci_land(c, _to, _amt))
        return True
    except ChainError:
        return False


def assert_block(c, blk, seed_total, tag):
    g = by_addr(c)
    _multi = {a: len(v) for a, v in g.items() if len(v) > 1}
    check(f"{tag} at block end every address holds <=1 coin", not _multi, _multi)
    _cons = total_local(c) + total_exported(c)
    _expect = seed_total + total_imported(c)
    check(f"{tag} the total supply is conserved (incl. CCI imports)",
          _cons == _expect, f"{_cons} ≠ {_expect}")
    _ids = [t.txid.hex() for t in blk.txs]
    check(f"{tag} no duplicate txid inside a block", len(_ids) == len(set(_ids)),
          len(_ids) - len(set(_ids)))
    _pairs = {}
    for i, t in enumerate(blk.txs):
        _pid = c._tx_group_of.get(t.txid.hex())
        if _pid:
            _pairs.setdefault(_pid, []).append((i, t))
    for _pid, _grp in _pairs.items():
        check(f"{tag} pair {_pid[:8]} both txs are present", len(_grp) == 2, _grp)
        if len(_grp) == 2:
            check(f"{tag} pair {_pid[:8]} the earlier tx comes first",
                  _grp[0][0] < _grp[1][0], [x[0] for x in _grp])


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    rng = random.Random(seed)
    tmp = tempfile.mkdtemp(prefix="stress_")
    try:
        c = TO.make_chain(os.path.join(tmp, "c"))
        c._cci_anchor_gate = lambda txs: (list(txs), [], None)
        TO.seed(c, [(A, 3000), (B, 2000), (Cc, 1500), (D, 1000), (E, 800)])
        _total0 = total_local(c)
        check("initially: each of the 5 addresses holds 1 coin", all(len(v) == 1 for v in by_addr(c).values()),
              {k: len(v) for k, v in by_addr(c).items()})
        print(f"initial total {_total0} random {rounds} rounds (seed {seed})...")

        _ops, _blocks = 0, 0
        for _i in range(rounds):
            _did = do_step(c, rng)
            _ops += 1 if _did else 0
            if rng.random() < 0.55 and c.mempool:
                blk = c.pack_block()
                if blk is not None:
                    _blocks += 1
                    assert_block(c, blk, _total0, f"h{blk.height}")
        while c.mempool:
            blk = c.pack_block()
            if blk is None:
                break
            _blocks += 1
            assert_block(c, blk, _total0, f"h{blk.height}")

        g = by_addr(c)
        check("after all blocks: every address holds <=1 coin", all(len(v) <= 1 for v in g.values()),
              {k: len(v) for k, v in g.items()})
        _exp = _total0 + total_imported(c)
        check(f"after all blocks: the total supply is conserved (incl. CCI import {total_imported(c)})",
              total_local(c) + total_exported(c) == _exp,
              f"{total_local(c)} + {total_exported(c)} ≠ {_exp}")
        check("no partial pair in the mempool (after self-heal a group is either fully in or fully out)",
              all(sum(1 for t in c.mempool
                      if c._tx_group_of.get(t.txid.hex()) == pid) == 2
                  for pid in {c._tx_group_of.get(t.txid.hex())
                              for t in c.mempool
                              if c._tx_group_of.get(t.txid.hex())} or []),
              {pid: sum(1 for t in c.mempool
                        if c._tx_group_of.get(t.txid.hex()) == pid)
               for pid in {c._tx_group_of.get(t.txid.hex()) for t in c.mempool
                           if c._tx_group_of.get(t.txid.hex())}})
        print(f"\ndone: {_ops} valid operations / {_blocks} blocks / "
              f"final state {len(local_utxos(c))} coins / exported {total_exported(c)}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
