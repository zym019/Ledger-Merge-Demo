import os
import sys

_DEMO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(_DEMO_ROOT, "chain"))
os.environ.setdefault('DEMO_CONFIG', os.path.join(_DEMO_ROOT, 'config.x1.json'))

import chain as CH
import model as M
from model import Transaction, TxOut, xout_key, xout_slot, fq_bytes
import zkcore.step_xaddr as S

OK = FAIL = 0


def check(name, cond, detail=''):
    global OK, FAIL
    if cond:
        OK += 1
        print(f'  [OK] {name}')
    else:
        FAIL += 1
        print(f'  [FAIL] {name}  {detail}')


def mk():
    f = object.__new__(CH.XChain)
    f.chain_id = 'x1'
    f.params = {}
    f.xout_seen = set()
    f.xout_pending = set()
    return f


def builder(outs, remark='grind'):
    def _b(ts):
        return Transaction([], outs, remark, None, chain_id='x1', ts=int(ts))
    return _b


TS0 = 1_700_000_000_000

print('== 1) bumping ts dodges a taken slot ==')
f = mk()
outs = [TxOut(100, b'alice', 'x2')]
tx0 = builder(outs)(TS0)
k0 = xout_key(tx0.txid, 'x2')
sl0 = xout_slot(fq_bytes(k0), S.KDEPTH)
f.xout_seen = {k0}
tx, tries = f.grind_xout(builder(outs), ts0=TS0)
k1 = xout_key(tx.txid, 'x2')
sl1 = xout_slot(fq_bytes(k1), S.KDEPTH)
check('bumping ts dodges the taken slot', sl1 != sl0, f'sl0={sl0} sl1={sl1}')
check('tries == 2 (first collision + 1 retry)', tries == 2, f'tries={tries}')
check('ts really increased', tx.ts > tx0.ts, f'{tx0.ts} -> {tx.ts}')
check('the new key is not in the taken set', k1 not in f.xout_seen)

print('== 2) in-chain txs are not retried ==')
f2 = mk()
f2.xout_seen = {b'q' * 32}
tx2, t2 = f2.grind_xout(builder([TxOut(100, b'bob', 'x1')]), ts0=TS0)
check('tries == 1', t2 == 1, f'tries={t2}')
check('the tx comes back as usual', tx2 is not None and tx2.chain_id == 'x1')

print('== 3) exhausting the retries fails closed ==')
f3 = mk()
f3.xout_seen = {b'z' * 32}
_orig = M.xout_slot
M.xout_slot = lambda k, d: 7
try:
    f3.grind_xout(builder(outs), ts0=TS0, max_tries=5)
    check('it should raise XOUT_GRIND_EXHAUSTED', False, 'it did not raise')
except CH.ChainError as e:
    check('it raises XOUT_GRIND_EXHAUSTED',
          getattr(e, 'code', '') == 'XOUT_GRIND_EXHAUSTED',
          f'code={getattr(e, "code", "")}')
finally:
    M.xout_slot = _orig

print('== 4) two different keys in one batch land on the same slot (the old code missed it) ==')
f4 = mk()
ka, kb = b'a' * 32, b'b' * 32
_orig = M.xout_slot
M.xout_slot = lambda k, d: 9
try:
    f4.assert_xout_slots_free([ka, kb])
    check('it should raise XOUT_SLOT_COLLISION', False, 'it did not raise')
except CH.ChainError as e:
    check('the same-batch collision is caught', getattr(e, 'code', '') == 'XOUT_SLOT_COLLISION', str(e)[:70])
finally:
    M.xout_slot = _orig

print('== 5) a repeated key is not a conflict ==')
f5 = mk()
try:
    f5.assert_xout_slots_free([ka, ka])
    check('a repeated key is let through', True)
except CH.ChainError as e:
    check('a repeated key is let through', False, str(e)[:70])

print('== 6) two phases: probing signs nothing, finalizing signs once ==')
from secp256k1 import privkey_to_pubkey as _p2p
_PRIV = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
_PUB = _p2p(_PRIV)
f6 = mk()
outs6 = [TxOut(100, b'alice', 'x2')]
def _mk_ins():
    return [M.TxIn(bytes.fromhex('11' * 32), 0, 'x1', _PUB)]


tx_seed = M.Transaction(_mk_ins(), outs6, 'grind', None, chain_id='x1', ts=TS0)
f6.xout_seen = {xout_key(tx_seed.txid, 'x2')}

_probe_txids, _signed = [], []


def _probe(ts):
    t = M.Transaction(_mk_ins(), outs6, 'grind', None, chain_id='x1', ts=int(ts))
    _probe_txids.append(t.txid)
    assert all(not i.permit for i in t.inputs), 'the probe phase must not sign'
    return t


def _fin(t):
    _signed.append(t.txid)
    t.sign_inputs(_PRIV)


tx6, tries6 = f6.grind_xout(_probe, ts0=TS0, finalize=_fin)
check('a collision => tries == 2', tries6 == 2, f'tries={tries6}')
check('the probe built 2 unsigned txs', len(_probe_txids) == 2, f'n={len(_probe_txids)}')
check('finalize is called once', len(_signed) == 1, f'n={len(_signed)}')
check('signing does not change the txid', tx6.txid == _probe_txids[-1], 'signing changed the txid')
check('the signature verifies afterwards', all(i.verify(_PUB, tx6) for i in tx6.inputs))
check('the finalized txid does not collide', xout_key(tx6.txid, 'x2') not in f6.xout_seen)

print(f'\nresult: {OK} passed, {FAIL} failed')
sys.exit(1 if FAIL else 0)
