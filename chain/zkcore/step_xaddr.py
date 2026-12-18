
from .hashing import blake3_hash
from .merkle import build_tree_sparse, compute_path_sparse
from model import (chain_elem, elem_of_bytes, u64_elem, slot_hex,
                   TXID_IN_SLOTS, TXID_OUT_SLOTS, TXID_XOUT_SLOTS,
                   SRC_CHAINS, src_tag_bits, slot_of, AUTH_TAG, auth_slot,
                   XOUT_TAG, xout_slot,
                   auth_hash_of, fq_str, fq_to_bytes, addr_elem, txid_elems)


import os as _os

ZK_PROFILES = {
    "prod": "62,64,16,12,32",
    "demo": "62,64,16,12,32",
}


def _profile_depths_raw():
    p = _os.environ.get("DEMO_CONFIG")
    if not p or not _os.path.isfile(p):
        return None, None
    try:
        import json as _json
        with open(p, encoding="utf-8") as f:
            cfg = _json.load(f)
        params = dict(cfg.get("params") or {})
        _prof = (_os.environ.get("DEMO_PROFILE") or "").strip()
        if _prof:
            _ov = ((cfg.get("profiles") or {}).get(_prof) or {}).get("params") or {}
            params.update(_ov)
    except Exception:
        return None, None
    _d = params.get("zk_depths")
    if _d:
        return (",".join(str(int(x)) for x in _d) if isinstance(_d, (list, tuple))
                else str(_d)), "params.zk_depths"
    _p = str(params.get("zk_profile") or "").strip().lower()
    if _p:
        if _p not in ZK_PROFILES:
            raise ValueError(
                f"invalid params.zk_profile={_p!r}: only "
                f"{sorted(ZK_PROFILES)} are allowed (or give 5 depths explicitly via params.zk_depths)")
        return ZK_PROFILES[_p], f"params.zk_profile={_p}"
    return None, None


def _depths():
    raw = _os.environ.get("ZK_DEPTHS")
    if not raw:
        _pe = (_os.environ.get("ZK_PROFILE") or "").strip().lower()
        if _pe:
            if _pe not in ZK_PROFILES:
                raise ValueError(
                    f"invalid ZK_PROFILE={_pe!r}: only {sorted(ZK_PROFILES)}"
                    f" (or give 5 depths explicitly via ZK_DEPTHS)")
            raw = ZK_PROFILES[_pe]
        else:
            _pr, _src = _profile_depths_raw()
            raw = _pr or ZK_PROFILES["demo"]
    try:
        vals = [int(x) for x in str(raw).split(",")]
    except Exception as e:
        raise ValueError(
            f"cannot parse ZK_DEPTHS as an integer list: {raw!r} ({e}). "
            f"expected \"KDEPTH,DEPTH,TXDEPTH,YDEPTH[,TREE_Y]\", default 62,64,16,12,32") from e
    if len(vals) == 4:
        vals.append(32)
    if len(vals) != 5 or not all(8 <= v <= 128 for v in vals):
        raise ValueError(
            f"invalid ZK_DEPTHS={raw!r}: needs 4-5 values, each within 8..128. "
            f"**it will not fall back to the defaults** (a silent fallback swaps the circuit => vk and data no longer match)")
    if vals[4] > 32:
        vals[4] = 32
    return vals[0], vals[1], vals[2], vals[3], vals[4]


KDEPTH, DEPTH, TXDEPTH, YDEPTH, TREE_Y_DEPTH = _depths()


def _profile_name():
    _pe = (_os.environ.get("ZK_PROFILE") or "").strip().lower()
    if _pe:
        return _pe
    _cur = (KDEPTH, DEPTH, TXDEPTH, YDEPTH, TREE_Y_DEPTH)
    for _n, _raw in ZK_PROFILES.items():
        if tuple(int(x) for x in _raw.split(",")) == _cur:
            return _n
    return "custom"


PROFILE_NAME = _profile_name()
EMPTY_TX_ROOT = build_tree_sparse({}, TXDEPTH)['root']
K_IN = 1
K_OUT = 1
K_USPEND = 2
K_UCREATE = 2
assert K_USPEND == TXID_IN_SLOTS, "K_USPEND must equal TXID_IN_SLOTS"
assert K_UCREATE == TXID_OUT_SLOTS, "K_UCREATE must equal TXID_OUT_SLOTS"
assert K_OUT == TXID_XOUT_SLOTS, "K_OUT must equal TXID_XOUT_SLOTS"

STATE_NAMES = ('xout_root', 'xin_root', 'utxo_root', 'balance', 'v',
               'txroot', 'tree_y', 'hash_y', 'height_y', 'chain_id', 'next_idx',
               'tx_count',
               'auth_acc',
               'auth_mint_sum', 'auth_burn_sum',
               'block_hash', 'prev_height', 'prev_ts', 'auth_root')
Z_LEN = len(STATE_NAMES)


def _wit_names():
    names = []
    names.append('block_ts')
    names.append('height')
    names.append('prev_block_hash')
    names += ['bal_plain', 'bal_salt']
    for j in range(K_OUT):
        names += [f'xout_en_{j}', f'xout_txid_{j}', f'xout_dst_{j}',
                  f'xout_amt_{j}', f'xout_pub_{j}']
        names += [f'xout_sib_{j}_{d}' for d in range(KDEPTH)]
    for j in range(K_IN):
        names += [f'xin_en_{j}', f'xin_ref_{j}', f'xin_idx_{j}',
                  f'xin_src_{j}', f'xin_amt_{j}']
        names += [f'xin_sib_{j}_{d}' for d in range(KDEPTH)]
        names += [f'xin_spv_en_{j}']
        names += [f'xin_h_c_{j}', f'xin_h_h_{j}', f'xin_h_p_{j}',
                  f'xin_h_t_{j}', f'xin_h_k_{j}']
        names += [f'xin_h_sib_{j}_{d}' for d in range(YDEPTH)]
        names += [f'xin_h_bit_{j}_{d}' for d in range(YDEPTH)]
        names += [f'xin_tx_sib_{j}_{d}' for d in range(TXDEPTH)]
        names += [f'xin_tx_bit_{j}_{d}' for d in range(TXDEPTH)]
        names += [f'yb_c_{j}', f'yb_h_{j}', f'yb_p_{j}', f'yb_r_{j}', f'yb_t_{j}',
                  f'height_ge_{j}']
        names += [f'ybit_sib_{j}_{d}' for d in range(TREE_Y_DEPTH)]
        names += [f'ybit_bit_{j}_{d}' for d in range(TREE_Y_DEPTH)]
        names += [f'xin_src_n_in_{j}', f'xin_src_n_out_{j}']
        for _k in (0, 1):
            names += [f'xin_src_in{_k}_ref_{j}', f'xin_src_in{_k}_idx_{j}',
                      f'xin_src_in{_k}_src_{j}']
        for _k in (0, 1):
            names += [f'xin_src_lo{_k}_amt_{j}',
                      f'xin_src_lo{_k}_pub_{j}', f'xin_src_lo{_k}_dst_{j}']
        names += [f'xin_src_xo_amt_{j}',
                  f'xin_src_xo_pub_{j}', f'xin_src_xo_dst_{j}',
                  f'xin_src_ts_{j}', f'xin_src_auth_{j}']
    for j in range(K_USPEND):
        names += [f'us_en_{j}', f'us_txid_{j}', f'us_idx_{j}',
                  f'us_slot_{j}', f'us_amt_{j}', f'us_src_{j}']
        names += [f'us_sib_{j}_{d}' for d in range(DEPTH)]
    for j in range(K_UCREATE):
        names += [f'uc_en_{j}', f'uc_txid_{j}', f'uc_idx_{j}',
                  f'uc_slot_{j}', f'uc_amt_{j}',
                  f'uc_pub_{j}', f'uc_dst_{j}']
        names += [f'uc_sib_{j}_{d}' for d in range(DEPTH)]
    for d in range(TXDEPTH):
        names += [f'tx_sib_{d}', f'tx_bit_{d}']
    names += ['auth_en', 'auth_amt', 'auth_burn']
    names += ['auth_op', 'auth_chain',
              'auth_el_amount', 'auth_expiry', 'auth_nonce']
    names += ['txid_self', 'tx_chain', 'tx_ts', 'auth_hash']
    return names


WIT_NAMES = _wit_names()
EN_NAMES = ([f'xout_en_{j}' for j in range(K_OUT)] +
            [f'xin_en_{j}' for j in range(K_IN)] +
            [f'xin_spv_en_{j}' for j in range(K_IN)] +
            [f'us_en_{j}' for j in range(K_USPEND)] +
            [f'uc_en_{j}' for j in range(K_UCREATE)] +
            ['auth_en', 'auth_burn'])
AMT_NAMES = ([f'xout_amt_{j}' for j in range(K_OUT)] +
             [f'xin_amt_{j}' for j in range(K_IN)] +
             [f'us_amt_{j}' for j in range(K_USPEND)] +
             [f'uc_amt_{j}' for j in range(K_UCREATE)] +
             ['auth_amt', 'auth_el_amount'])

AMT_RANGE_NAMES = ([f'us_amt_{j}' for j in range(K_USPEND)] +
                   [f'uc_amt_{j}' for j in range(K_UCREATE)] +
                   ['auth_amt'])




def _fq(x):
    if isinstance(x, str):
        return chain_elem(x)
    return int(x)


def xout_key_of(txid, dst) -> int:
    return blake3_hash([int(txid), _fq(dst)])


def xin_key_of(ref, dst) -> int:
    return blake3_hash([int(ref), _fq(dst)])


def utxo_key_of(txid, index, amount) -> int:
    return blake3_hash([int(txid), int(index), int(amount)])


def empty_trees():
    return (build_tree_sparse({}, KDEPTH), build_tree_sparse({}, KDEPTH),
            build_tree_sparse({}, DEPTH),
            build_tree_sparse({}, TREE_Y_DEPTH))


def keys_to_root(keys, srcs):
    if len(srcs) != len(keys):
        raise ValueError(f"keys/srcs length mismatch: {len(keys)} vs {len(srcs)}")
    leaves = {}
    for k, s in zip(keys, srcs):
        kk = int(k)
        sl = slot_of(kk, s, KDEPTH)
        if sl in leaves and leaves[sl] != kk:
            raise ValueError(f"cross-chain key slot collision: slot {sl} (KDEPTH={KDEPTH},"
                             f"source chain {s})")
        leaves[sl] = kk
    return build_tree_sparse(leaves, KDEPTH)['root']


def tx_tree_root(txids):
    leaves = {i: int(fq_of(txid)) for i, txid in enumerate(txids)}
    return build_tree_sparse(leaves, TXDEPTH)['root']


def tx_path_for(txids, idx):
    leaves = {i: int(fq_of(txid)) for i, txid in enumerate(txids)}
    tree = build_tree_sparse(leaves, TXDEPTH)
    return compute_path_sparse(idx, tree)


def fq_of(x):
    if isinstance(x, int):
        return x
    if isinstance(x, (bytes, bytearray)):
        return elem_of_bytes(x)
    return int(x)


def y_included_leaf_fq(header: dict) -> int:
    from model import fq_hex, mark_to_fq
    return blake3_hash([
        chain_elem(header["chain_id"]), u64_elem(header["height"]),
        fq_hex(header["prev"]),
        fq_hex(header["txroot"]),
        mark_to_fq(header["mark"])])


def y_root_and_path(headers):
    leaves = {i: y_included_leaf_fq(h) for i, h in enumerate(headers)}
    tree = build_tree_sparse(leaves, YDEPTH)
    paths = [compute_path_sparse(i, tree) for i in range(len(headers))]
    return tree['root'], paths


def auth_slot_index(j: int) -> int:
    if j < 0:
        raise ValueError(f"invalid auth slot index: {j}")
    idx = (1 << YDEPTH) - 1 - j
    if idx < 0:
        raise ValueError(f"auth slot exceeds the root_y capacity: j={j} (YDEPTH={YDEPTH})")
    return idx


def _fill(vals, prefix, fields, key_fn, tree, preimages, nslots, spend, slots=None,
          amounts=None, tx_path=None, depth=None, slot_fn=None,
          extra_key=None, extra_slot=None):
    if depth is None:
        depth = KDEPTH if slots is None else DEPTH
    leaves = dict(tree['leaves'])
    cur = tree
    for j in range(nslots):
        if j < len(preimages):
            pre = preimages[j]
            key = key_fn(*pre)
            if slots is not None:
                slot = slots[j]
            elif slot_fn is not None:
                slot = slot_fn(key, pre)
            else:
                slot = int(key) % (1 << depth)
            sibs, _ = compute_path_sparse(slot, cur)
            vals[f'{prefix}_en_{j}'] = int(1)
            for nm, val in zip(fields, pre):
                if isinstance(val, str):
                    vals[f'{prefix}_{nm}_{j}'] = chain_elem(val)
                else:
                    if prefix in ('uc', 'xout') and nm == 'pub':
                        vals[f'{prefix}_{nm}_{j}'] = addr_elem(val)
                    else:
                        vals[f'{prefix}_{nm}_{j}'] = int(val)
            vals[f'{prefix}_slot_{j}'] = int(slot)
            if amounts is not None:
                vals[f'{prefix}_amt_{j}'] = int(amounts[j])
            for d in range(depth):
                vals[f'{prefix}_sib_{j}_{d}'] = sibs[d]
            if spend:
                leaves.pop(slot, None)
            else:
                leaves[slot] = key
            cur = build_tree_sparse(leaves, depth)
        else:
            vals[f'{prefix}_en_{j}'] = int(0)
            for nm in fields:
                vals[f'{prefix}_{nm}_{j}'] = int(0)
            vals[f'{prefix}_slot_{j}'] = int(0)
            vals[f'{prefix}_amt_{j}'] = int(0)
            for d in range(depth):
                vals[f'{prefix}_sib_{j}_{d}'] = int(0)
    if extra_key is not None:
        if extra_slot is None:
            raise ValueError("extra_key requires extra_slot")
        sibs, _ = compute_path_sparse(extra_slot, cur)
        for d in range(depth):
            vals[f'{prefix}_sib_0_{d}'] = sibs[d]
        leaves[extra_slot] = extra_key
        cur = build_tree_sparse(leaves, depth)
    if tx_path is not None:
        sibs, bits = tx_path
        for d in range(TXDEPTH):
            vals[f'tx_sib_{d}'] = int(sibs[d])
            vals[f'tx_bit_{d}'] = int(bits[d])
    else:
        for d in range(TXDEPTH):
            vals[f'tx_sib_{d}'] = int(0)
            vals[f'tx_bit_{d}'] = int(0)
    return cur


def _fill_spv(vals, in_spv, auth_spv=None):
    for j in range(K_IN):
        sp = (in_spv[j] if in_spv is not None and j < len(in_spv) else None)
        if sp:
            vals[f'xin_spv_en_{j}'] = int(1)
            m = (('xin_h_c', 'c'), ('xin_h_h', 'h'),
                 ('xin_h_p', 'p'), ('xin_h_t', 't'),
                 ('xin_h_k', 'k'))
            for nm, key in m:
                vals[f'{nm}_{j}'] = int(sp[key])
            for d in range(YDEPTH):
                vals[f'xin_h_sib_{j}_{d}'] = int(sp['h_sib'][d])
                vals[f'xin_h_bit_{j}_{d}'] = int(sp['h_bit'][d])
            for d in range(TXDEPTH):
                vals[f'xin_tx_sib_{j}_{d}'] = int(sp['tx_sib'][d])
                vals[f'xin_tx_bit_{j}_{d}'] = int(sp['tx_bit'][d])
            for nm, key in (('yb_c', 'y_c'), ('yb_h', 'y_h'),
                            ('yb_p', 'y_p'), ('yb_r', 'y_r'),
                            ('yb_t', 'y_t')):
                vals[f'{nm}_{j}'] = int(sp[key])
            vals[f'height_ge_{j}'] = int(1)
            for d in range(TREE_Y_DEPTH):
                vals[f'ybit_sib_{j}_{d}'] = int(sp['ybit_sib'][d])
                vals[f'ybit_bit_{j}_{d}'] = int(sp['ybit_bit'][d])
            _se = list(sp.get('src_elems') or [])
            _se_names = (
                [None]
                + ['n_in', 'n_out']
                + [f'in{k}_{f}' for k in (0, 1) for f in ('ref', 'idx', 'src')]
                + [f'lo{k}_{f}' for k in (0, 1)
                   for f in ('amt', 'pub', 'dst')]
                + [f'xo_{f}' for f in ('amt', 'pub', 'dst')]
                + ['ts', 'auth'])
            _off = 1
            for _nm in _se_names[1:]:
                _v = _se[_off] if _off < len(_se) else int(0)
                vals[f'xin_src_{_nm}_{j}'] = int(_v)
                _off += 1
        else:
            vals[f'xin_spv_en_{j}'] = int(0)
            vals[f'height_ge_{j}'] = int(0)
            for nm in ('xin_h_c', 'xin_h_h', 'xin_h_p',
                       'xin_h_t', 'xin_h_k'):
                vals[f'{nm}_{j}'] = int(0)
            for d in range(YDEPTH):
                vals[f'xin_h_sib_{j}_{d}'] = int(0)
                vals[f'xin_h_bit_{j}_{d}'] = int(0)
            for d in range(TXDEPTH):
                vals[f'xin_tx_sib_{j}_{d}'] = int(0)
                vals[f'xin_tx_bit_{j}_{d}'] = int(0)
            for nm in ('yb_c', 'yb_h', 'yb_p', 'yb_r', 'yb_t'):
                vals[f'{nm}_{j}'] = int(0)
            for d in range(TREE_Y_DEPTH):
                vals[f'ybit_sib_{j}_{d}'] = int(0)
                vals[f'ybit_bit_{j}_{d}'] = int(0)
            for _nm in ('n_in', 'n_out'):
                vals[f'xin_src_{_nm}_{j}'] = int(0)
            for _k in (0, 1):
                for _f in ('ref', 'idx', 'src'):
                    vals[f'xin_src_in{_k}_{_f}_{j}'] = int(0)
            for _k in (0, 1):
                for _f in ('amt', 'pub', 'dst'):
                    vals[f'xin_src_lo{_k}_{_f}_{j}'] = int(0)
            for _f in ('amt', 'pub', 'dst'):
                vals[f'xin_src_xo_{_f}_{j}'] = int(0)
            vals[f'xin_src_ts_{j}'] = int(0)
            vals[f'xin_src_auth_{j}'] = int(0)
    if auth_spv:
        _au = auth_spv
        vals['height_ge_0'] = int(1)
        for nm, key in (('yb_c', 'y_c'), ('yb_h', 'y_h'),
                        ('yb_p', 'y_p'), ('yb_r', 'y_r'), ('yb_t', 'y_t')):
            vals[f'{nm}_0'] = int(_au[key])
        for d in range(YDEPTH):
            vals[f'xin_h_sib_0_{d}'] = int(_au['h_sib'][d])
            vals[f'xin_h_bit_0_{d}'] = int(_au['h_bit'][d])
        for d in range(TREE_Y_DEPTH):
            vals[f'ybit_sib_0_{d}'] = int(_au['ybit_sib'][d])
            vals[f'ybit_bit_0_{d}'] = int(_au['ybit_bit'][d])


def make_tx_vals(xout_tree, xin_tree, utxo_tree,
                 out_pre, in_pre, ucreate_pre, uspend_pre,
                 uc_slots=None, us_slots=None,
                 in_amts=None, tx_path=None, in_spv=None,
                 auth_en=0, auth_amt=0, auth_burn=0,
                 txid_self=None, tx_chain=None, auth_hash=None,
                 auth_elems=None, tx_ts=0, auth_spv=None):
    if in_amts is None:
        in_amts = [0] * len(in_pre)
    lims = [(len(out_pre), K_OUT, 'xout'), (len(in_pre), K_IN, 'xin'),
            (len(ucreate_pre), K_UCREATE, 'uc'), (len(uspend_pre), K_USPEND, 'us')]
    for n, k, nm in lims:
        if n > k:
            raise ValueError(f"{nm} out of range: {n}>{k} (split the tx or raise K)")
    if uc_slots is None:
        uc_slots = [0] * len(ucreate_pre)
    if us_slots is None:
        us_slots = [0] * len(uspend_pre)
    vals = {}
    if tx_chain is None:
        raise ValueError("make_tx_vals requires tx_chain: cross-chain key slot tags use this chain,"
                         "without it the slot cannot be determined (equivalent to swapping the tree)")
    _txc = tx_chain
    uniq_new = _fill(vals, 'xout', ['txid', 'dst', 'amt', 'pub'],
                     lambda t, d, a, p: xout_key_of(t, d),
                     xout_tree, out_pre, K_OUT, spend=False, amounts=None,
                     slot_fn=lambda key, pre: xout_slot(key, KDEPTH),
                     tx_path=tx_path)
    _extra_key = int(auth_hash) if (auth_en and auth_hash is not None) else None
    _extra_slot = (auth_slot(int(_extra_key), KDEPTH)
                   if _extra_key is not None else None)
    uniq_new = _fill(vals, 'xin', ['ref', 'idx', 'src'],
                    lambda t, i, sc: xin_key_of(t, _txc),
                    uniq_new, in_pre, K_IN, spend=False, amounts=in_amts,
                    slot_fn=lambda key, pre: slot_of(key, pre[2], KDEPTH),
                    tx_path=tx_path,
                    extra_key=_extra_key, extra_slot=_extra_slot)
    _fill_spv(vals, in_spv, auth_spv=auth_spv)
    utxo_new = _fill(vals, 'us', ['txid', 'idx', 'amt', 'src'],
                     lambda t, i, a, s: utxo_key_of(t, i, a),
                     utxo_tree, uspend_pre, K_USPEND, spend=True, slots=us_slots,
                     tx_path=tx_path)
    utxo_new = _fill(vals, 'uc', ['txid', 'idx', 'amt', 'pub', 'dst'],
                     lambda t, i, a, p, d: utxo_key_of(t, i, a),
                     utxo_new, ucreate_pre, K_UCREATE, spend=False,
                     slots=uc_slots, tx_path=tx_path)
    vals['auth_en'] = int(auth_en)
    vals['auth_amt'] = int(auth_amt)
    vals['auth_burn'] = int(auth_burn)
    _ae = list(auth_elems) if auth_elems else [int(0)] * 5
    for _nm, _v in zip(('auth_op', 'auth_chain', 'auth_el_amount',
                        'auth_expiry', 'auth_nonce'), _ae):
        vals[_nm] = int(_v)
    vals['txid_self'] = int(txid_self) if txid_self is not None else int(0)
    vals['tx_chain'] = int(tx_chain) if tx_chain is not None else int(0)
    vals['auth_hash'] = int(auth_hash) if auth_hash is not None else int(0)
    vals['tx_ts'] = int(tx_ts)
    return vals, uniq_new, uniq_new, utxo_new


def txid_self_vals(chain_id, us, uc, xout, auth=None, ts=0):
    class _I:
        __slots__ = ("ref_txid", "index", "src_chain")

        def __init__(self, ref, index, src):
            self.ref_txid, self.index, self.src_chain = ref, index, src

    class _O:
        __slots__ = ("amount", "addr", "dst")

        def __init__(self, amount, pubkey, dst):
            self.amount, self.addr, self.dst = amount, pubkey, dst

    def _b(x):
        return x if isinstance(x, (bytes, bytearray)) else fq_to_bytes(x)

    e = txid_elems(chain_id,
                   [_I(_b(r), i, s) for (r, i, s) in us],
                   [_O(a, _b(p), d) for (a, p, d) in list(uc) + list(xout)],
                   auth, int(ts))
    return (blake3_hash(e), chain_elem(chain_id), auth_hash_of(auth))


