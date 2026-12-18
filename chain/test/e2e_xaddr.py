

import os
import sys
import time

_CHAIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _CHAIN_DIR)

from model import fq_bytes, fq_str
from zkcore.hashing import blake3_hash
from zkcore import step_xaddr as SXA
from zkcore import zk_export as ZE

ZK_EXE = os.environ.get("ZK_EXE") or ZE._default_exe()


def _h32(pre: bytes) -> int:
    return int(int.from_bytes(pre, "big"))


def build_block():
    G = _h32(bytes.fromhex("ee" * 32))
    A = _h32(bytes.fromhex("a1" * 32))
    B = _h32(bytes.fromhex("b2" * 32))
    PUB = fq_bytes(bytes([2]) * 33)
    from model import txid_elems_of_tx_dict
    from zkcore.hashing import blake3_hash as _ph_x
    _src_tx_x = {"chain_id": "x2", "remark": "cco",
                 "in": [{"ref": _h32(bytes.fromhex("ee" * 32)), "index": 0,
                         "src": "x2"}],
                 "out": [{"amount": 50,
                          "addr": PUB, "dst": "x1"}]}
    _src_elems_x = txid_elems_of_tx_dict(_src_tx_x)
    ref = _ph_x(_src_elems_x)
    ut0 = SXA.build_tree_sparse({0: SXA.utxo_key_of(G, 0, 100)}, SXA.DEPTH)
    _e = SXA.empty_trees()
    uniq0 = _e[0]
    xo0 = xi0 = uniq0
    tw0 = SXA.txid_self_vals("x1", [(G, 0, "x1")],
                             [(60, PUB, "x1"), (40, PUB, "x1")], [])
    A = tw0[0]
    tw1 = SXA.txid_self_vals("x1", [(A, 1, "x1")],
                             [], [(40, PUB, "x2")])
    tw2 = SXA.txid_self_vals("x1", [(ref, 0, "x2")], [(50, PUB, "x1")], [])
    _txids = [tw0[0], tw1[0], tw2[0]]
    txroot = SXA.tx_tree_root([])
    def _stepwise(i):
        t = SXA.build_tree_sparse({k: _txids[k] for k in range(i)}, SXA.TXDEPTH)
        return SXA.compute_path_sparse(i, t)
    tp0 = _stepwise(0)
    tp1 = _stepwise(1)
    tp2 = _stepwise(2)
    src_chain_fq = fq_str("x2")
    src_tree = SXA.build_tree_sparse({0: ref}, SXA.TXDEPTH)
    src_txroot = src_tree['root']
    src_path = SXA.compute_path_sparse(0, src_tree)
    y_leaf = blake3_hash([src_chain_fq, int(5), int(0), src_txroot, int(0)])
    y_tree = SXA.build_tree_sparse({0: y_leaf}, SXA.YDEPTH)
    root_y_val = y_tree['root']
    y_path = SXA.compute_path_sparse(0, y_tree)
    Y_TS = 7
    y_hdr_hash = blake3_hash([fq_str("y"), int(3), int(0), root_y_val, int(Y_TS)])
    ty_tree = SXA.build_tree_sparse({3: y_hdr_hash}, SXA.TREE_Y_DEPTH)
    ty_path = SXA.compute_path_sparse(3, ty_tree)
    _balc = lambda x: blake3_hash([int(x), int(0)])
    z0 = [uniq0['root'], uniq0['root'], ut0['root'], _balc(100), int(2), txroot,
          ty_tree['root'], int(0), int(0), fq_str("x1"), int(1), int(0), int(0), int(0), int(0),
          int(0), int(0), int(0), uniq0['root']]

    v0, uniq1, _, ut1 = SXA.make_tx_vals(
        uniq0, uniq0, ut0,
        out_pre=[], in_pre=[],
        ucreate_pre=[(A, 0, 60, PUB, "x1"),
                     (A, 1, 40, PUB, "x1")],
        uspend_pre=[(G, 0, 100, "x1")],
        uc_slots=[1, 2], us_slots=[0], tx_path=tp0,
        txid_self=tw0[0], tx_chain=tw0[1], auth_hash=tw0[2])
    v1b, uniq1b, _, ut1b = SXA.make_tx_vals(
        uniq1, uniq1, ut1,
        out_pre=[(tw1[0], "x2", 40, PUB)], in_pre=[],
        ucreate_pre=[],
        uspend_pre=[(A, 1, 40, "x1")],
        uc_slots=[], us_slots=[2], tx_path=tp1,
        txid_self=tw1[0], tx_chain=tw1[1], auth_hash=tw1[2])
    spv1 = {'c': src_chain_fq, 'h': int(5), 'p': int(0),
            't': src_txroot, 'k': int(0),
            'h_sib': y_path[0], 'h_bit': y_path[1],
            'tx_sib': src_path[0], 'tx_bit': src_path[1],
            'y_c': fq_str("y"), 'y_h': int(3), 'y_p': int(0), 'y_r': root_y_val,
            'y_t': int(Y_TS),
            'ybit_sib': ty_path[0], 'ybit_bit': ty_path[1],
            'src_elems': _src_elems_x}
    v2, uniq2, _, ut2 = SXA.make_tx_vals(
        uniq1b, uniq1b, ut1b,
        out_pre=[], in_pre=[(ref, 0, fq_str("x2"))],
        ucreate_pre=[(tw2[0], 0, 50, PUB, "x1")], uspend_pre=[],
        uc_slots=[3], us_slots=[], in_amts=[50], tx_path=tp2,
        txid_self=tw2[0], tx_chain=tw2[1], auth_hash=tw2[2],
        in_spv=[spv1])
    for _v, _b in ((v0, 100), (v1b, 100), (v2, 60)):
        _v['bal_plain'] = int(_b)
        _v['bal_salt'] = int(0)
    steps_in = [(uniq0, uniq0, ut0), (uniq1, uniq1, ut1), (uniq1b, uniq1b, ut1b)]
    return z0, [v0, v1b, v2], steps_in, (uniq2, uniq2, ut2)
