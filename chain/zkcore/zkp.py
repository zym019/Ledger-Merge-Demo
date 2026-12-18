
import os

import config as C
from model import (chain_elem, elem_of, elem_of_bytes, u64_elem, slot_hex,
                   auth_hash_of, auth_elems, block_header_hash, block_header_hash_hex,
                   canonical, dst_elem,
                   chain_num, fq_bytes,
                   fq_str,
                   fq_to_bytes, fq_to_hex,
                   blake3_bytes, blake3_bytes_hex, blake3_hash, xin_key,
                   xout_key, recipient_to_json, SRC_CHAINS)
from . import step_xaddr as SXA
from . import zk_export as ZE

CFG = C.load(os.environ.get("DEMO_CONFIG"))
BACKEND = C.zkp_backend(CFG)
PROOF_MODE = C.proof_mode(CFG)
NEED_SNARK = PROOF_MODE != "tee"
from . import hashing as _P
HASH_BYTES = _P.HASH_BYTES
ZERO_HEX = "00" * HASH_BYTES


def _circuit_impl_digest() -> str:
    import ast
    import hashlib

    def _strip_docstring(tree):
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef,
                                 ast.FunctionDef, ast.AsyncFunctionDef)):
                b = getattr(node, "body", None)
                if (b and isinstance(b[0], ast.Expr)
                        and isinstance(b[0].value, ast.Constant)
                        and isinstance(b[0].value.value, str)):
                    b.pop(0)
        return tree

    here = os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha256()
    for name in ("step_xaddr.py", "hashing.py", "merkle.py"):
        with open(os.path.join(here, name), encoding="utf-8") as f:
            tree = _strip_docstring(ast.parse(f.read()))
        h.update(ast.dump(tree).encode())
    return h.hexdigest()[:8]


_CIRCUIT_IMPL = _circuit_impl_digest()
_VARIANT_SUFFIX = "_" + _CIRCUIT_IMPL + "_" + _P.HASH_TAG
_ZKP_CFG = C.zkp_cfg()
CIRCUIT_ID = "%s_k%d_d%d_t%d_y%d_ty%d_n%d%s%s" % (
    _ZKP_CFG.get("circuit_id") or CFG["params"].get("zk_circuit_id", "poc_xaddr"),
    SXA.KDEPTH, SXA.DEPTH, SXA.TXDEPTH, SXA.YDEPTH, SXA.TREE_Y_DEPTH,
    len(SXA.SRC_CHAINS),
    _VARIANT_SUFFIX,
    ("" if (SXA.K_USPEND, SXA.K_UCREATE) == (2, 2)
     else "_i%do%d" % (SXA.K_USPEND, SXA.K_UCREATE)))

CHAIN_IDX = SXA.STATE_NAMES.index("chain_id")
ZK_EXE = os.environ.get("ZK_EXE") or ZE._default_exe()

WITNESS_BACKEND = (os.environ.get("ZK_WITNESS") or "python").strip().lower()
if WITNESS_BACKEND not in ("rust", "python"):
    raise RuntimeError(
        f"invalid ZK_WITNESS={WITNESS_BACKEND!r}: only 'python' (default) / 'rust' (for parity checks) are accepted")


def _spv_json(sp):
    if not sp:
        return None

    def hx(k):
        return fq_to_hex(int(sp.get(k) or 0))

    def arr(k, n):
        a = [int(x) for x in (sp.get(k) or [])]
        return a + [0] * (n - len(a)) if len(a) < n else a

    return {
        "c": hx("c"), "h": hx("h"), "p": hx("p"), "t": hx("t"), "k": hx("k"),
        "h_sib": [fq_to_hex(x) for x in arr("h_sib", SXA.YDEPTH)],
        "h_bit": arr("h_bit", SXA.YDEPTH),
        "tx_sib": [fq_to_hex(x) for x in arr("tx_sib", SXA.TXDEPTH)],
        "tx_bit": arr("tx_bit", SXA.TXDEPTH),
        "y_c": hx("y_c"), "y_h": hx("y_h"), "y_p": hx("y_p"),
        "y_r": hx("y_r"), "y_t": hx("y_t"),
        "ybit_sib": [fq_to_hex(x) for x in arr("ybit_sib", SXA.TREE_Y_DEPTH)],
        "ybit_bit": arr("ybit_bit", SXA.TREE_Y_DEPTH),
        "src_elems": [fq_to_hex(int(x)) for x in (sp.get("src_elems") or [])],
    }


def _tree_json(tree) -> dict:
    return {"leaves": {str(int(k)): fq_to_hex(int(v))
                       for k, v in (tree.get("leaves") or {}).items()}}


def _witness_rust(steps_sem, xo_in, xi_in, utxo_tree_in):
    from . import zk_binius as ZB

    if (xo_in.get("leaves") or {}) != (xi_in.get("leaves") or {}):
        raise RuntimeError(
            "ZK_WITNESS=rust requires xout_tree_in and xin_tree_in to be the **same** merged uniqueness tree"
            " (under the single-tree scheme chain._xout_tree()/_xin_tree() are identical);"
            "two different trees => set ZK_WITNESS=python")
    exe = ZE.require_exe(ZK_EXE)
    ZB.require_hash_match(exe)

    doc = {
        "depths": {"k": SXA.KDEPTH, "d": SXA.DEPTH, "tx": SXA.TXDEPTH,
                   "y": SXA.YDEPTH, "tree_y": SXA.TREE_Y_DEPTH},
        "chains": list(SRC_CHAINS),
        "wit_names": list(SXA.WIT_NAMES),
        "trees": {"uniq": _tree_json(xo_in), "utxo": _tree_json(utxo_tree_in)},
        "steps": steps_sem,
    }
    import json as _json
    import subprocess
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".wstep.json", delete=False,
                                     encoding="utf-8") as f:
        _json.dump(doc, f, ensure_ascii=False)
        inp = f.name
    try:
        r = subprocess.run([exe, "gensteps", "--input", inp],
                           capture_output=True, text=True, timeout=1800)
    finally:
        try:
            os.unlink(inp)
        except OSError:
            pass
    out = (r.stdout or "").strip()
    if r.returncode != 0 or not out:
        raise RuntimeError(
            f"witness(rust) call failed (rc={r.returncode}): "
            f"{(r.stderr or out or 'no output')[-900:]}")
    try:
        got = _json.loads(out)
    except ValueError as e:
        raise RuntimeError(f"witness(rust) output is not JSON: {e}: {out[:300]}")
    if not got.get("ok"):
        raise RuntimeError(f"witness(rust) returned failure: {got.get('msg')}")
    steps = got.get("steps") or []
    if len(steps) != len(steps_sem):
        raise RuntimeError(
            f"witness(rust) step count {len(steps)} != expected {len(steps_sem)}")
    vals_list = [{nm: slot_hex(st.get(nm) or "0") for nm in SXA.WIT_NAMES}
                 for st in steps]

    states = got.get("tree_states") or []
    roots_step = []
    for st in states:
        _ur = slot_hex(st.get("uniq_root") or "0")
        roots_step.append((_ur, _ur, slot_hex(st.get("utxo_root") or "0")))

    def _rebuild(leaves_json, root_hex, depth):
        lv = {int(k): slot_hex(v) for k, v in (leaves_json or {}).items()}
        t = SXA.build_tree_sparse(lv, depth)
        if root_hex and int(t["root"]) != slot_hex(root_hex):
            raise RuntimeError(
                "witness(rust) end-state root does not match the local recomputation (encoding fork): "
                f"leaves={len(lv)} rust={root_hex} py={fq_to_hex(int(t['root']))}")
        return t

    if states:
        uniq = _rebuild(states[-1].get("uniq_leaves"), got.get("final_uniq_root"),
                        SXA.KDEPTH)
        utxo = _rebuild(states[-1].get("utxo_leaves"), got.get("final_utxo_root"),
                        SXA.DEPTH)
    else:
        uniq, utxo = xo_in, utxo_tree_in
    return vals_list, uniq, uniq, utxo, roots_step


def xout_keys(chain_id: str, txs) -> list:
    keys = [xout_key(tx.txid, o.dst) for tx in txs for o in tx.outputs
            if o.dst != chain_id]
    keys.sort()
    return keys


def xin_pairs(chain_id: str, txs) -> list:
    pairs = [(xin_key(i.ref_txid, chain_id), i.src_chain) for tx in txs
             for i in tx.inputs if i.src_chain != chain_id]
    pairs.sort()
    return pairs


def xin_keys(chain_id: str, txs) -> list:
    return [k for k, _ in xin_pairs(chain_id, txs)]


def compute_public_inputs(header: dict, txs) -> dict:
    _cid = header["chain_id"]
    outs = xout_keys(_cid, txs)
    ins_pairs = xin_pairs(_cid, txs)
    ins = [k for k, _ in ins_pairs]
    r_out = SXA.keys_to_root([fq_bytes(k) for k in outs], [_cid] * len(outs))
    r_in = SXA.keys_to_root([fq_bytes(k) for k, _ in ins_pairs],
                            [sc for _, sc in ins_pairs])
    return {
        "chain_id": header["chain_id"],
        "xout_root": fq_to_hex(r_out),
        "xin_root": fq_to_hex(r_in),
    }


def _auth_commit(auth: dict):
    p = auth.get("payload") or {}
    sig_hex = auth.get("sig") or ""
    sig_fq = fq_bytes(bytes.fromhex(sig_hex)) if sig_hex else int(0)
    return blake3_hash([blake3_bytes(canonical(p)), sig_fq])


def auth_acc_of(auths) -> int:
    from model import auth_acc_of as _acc_of
    return int(int(_acc_of(auths)))


def block_auth_commit(txs):
    auths = [tx.auth for tx in txs
             if getattr(tx, "auth", None) and tx.auth.get("payload") is not None]
    if not auths:
        return int(0), []
    commit = blake3_hash([_auth_commit(a) for a in auths])
    nonces = [(a["payload"].get("nonce") or "") for a in auths]
    return commit, nonces


def _tx_preimages(chain_id, tx):
    out_pre = [(elem_of(tx.txid), dst_elem(o.dst), o.amount,
                o.addr)
               for o in tx.outputs if o.dst != chain_id]
    uc_pre = [(elem_of(tx.txid), idx)
              for idx, o in enumerate(tx.outputs) if o.dst == chain_id]
    us_pre = [(elem_of(i.ref_txid), i.index, i.src_chain)
              for i in tx.inputs if i.src_chain == chain_id]
    xin_pre = [(elem_of(i.ref_txid), i.index, i.src_chain)
               for i in tx.inputs if i.src_chain != chain_id]
    return out_pre, uc_pre, us_pre, xin_pre


def _txid_bytes(txid):
    return txid if isinstance(txid, (bytes, bytearray)) else fq_to_bytes(txid)


def _txid_fq(txid):
    return txid if isinstance(txid, int) else elem_of(txid)


def _canon_txid(t):
    return fq_to_bytes(t) if isinstance(t, int) else fq_to_bytes(fq_bytes(bytes(t)))


class WitnessLookupMissing(ValueError):

    def __init__(self, table, src_chain, txid, index):
        _t = txid.hex() if isinstance(txid, (bytes, bytearray)) else str(txid)
        self.table, self.src_chain, self.txid, self.index = table, src_chain, _t, int(index)
        super().__init__(
            f"witness table is missing an entry: input (src={src_chain}, txid={_t}, index={int(index)}) "
            f"is not in {table} -- the chain layer must fill it in first; letting it through only makes amt_of silently return 0,"
            f"and the circuit then fails the .cco.amt / .conservation constraints")


def missing_amount_keys(txs, amount_lookup):
    if amount_lookup is None:
        return []
    keys = {(c, _canon_txid(t), i) for (c, t, i) in amount_lookup}
    miss, seen = [], set()
    for tx in txs:
        for i in tx.inputs:
            k = (i.src_chain, _canon_txid(i.ref_txid), int(i.index))
            if k in keys or k in seen:
                continue
            seen.add(k)
            miss.append((k[0], k[1].hex(), k[2]))
    return miss


def _make_slot_fn(chain_id, utxo_tree_in, slot_lookup, nxt_box=None):
    if slot_lookup is not None:
        if callable(slot_lookup):
            return slot_lookup
        def dlook(cid, txid, idx, amt=0):
            return slot_lookup[(cid, _txid_bytes(txid), idx)]
        return dlook
    slot_by_key = {int(v): k for k, v in utxo_tree_in['leaves'].items()}
    used = set(int(s) for s in utxo_tree_in['leaves'].keys())
    cache = {}
    box = nxt_box if nxt_box is not None else [0]

    def auto(cid, txid, idx, amt=0):
        k = (cid, _txid_bytes(txid), idx)
        if k in cache:
            return cache[k]
        kv = int(SXA.utxo_key_of(_txid_fq(txid), idx, amt))
        s = slot_by_key.get(kv)
        if s is None:
            s = box[0]
            while s in used:
                s += 1
            box[0] = s + 1
            used.add(s)
        cache[k] = s
        return s
    return auto


def _tx_tree_and_root(txs):
    txids = [SXA.fq_of(tx.txid) for tx in txs]
    tree = SXA.build_tree_sparse({i: tid for i, tid in enumerate(txids)}, SXA.TXDEPTH)
    return tree, tree['root']


def _to_fq(x):
    if x is None:
        return int(0)
    if isinstance(x, str):
        return slot_hex(x)
    return int(x)


class _TxAcc:

    def __init__(self, depth):
        self.depth = depth
        self.lv = [dict() for _ in range(depth + 1)]
        self.zero = [int(0)]
        for d in range(1, depth + 1):
            self.zero.append(SXA.blake3_hash([self.zero[d - 1], self.zero[d - 1]]))

    def _at(self, d, i):
        return self.lv[d].get(i, self.zero[d])

    def set(self, idx, v):
        self.lv[0][idx] = int(v)
        for d in range(self.depth):
            i = idx >> d
            self.lv[d + 1][i >> 1] = SXA.blake3_hash([self._at(d, i & ~1), self._at(d, i | 1)])

    def root(self):
        return self._at(self.depth, 0)


def _state_chain(z0, vals_list, roots_step, txids):
    txacc = _TxAcc(SXA.TXDEPTH)
    out = []
    z = list(z0)
    for i, v in enumerate(vals_list):
        g = lambda nm: int(v.get(nm, 0))
        zn = list(z)
        ur = int(roots_step[i][0])
        zn[0], zn[1], zn[18] = ur, ur, ur
        zn[2] = int(roots_step[i][2])
        txacc.set(i, int(txids[i]))
        txroot = txacc.root()
        zn[5] = txroot
        zn[6] = z[6]
        bal = (g('bal_plain') + g('xin_en_0') * g('xin_amt_0')
               + g('auth_en') * g('auth_amt') - g('auth_en') * g('auth_burn') * g('auth_amt')
               - g('xout_en_0') * g('xout_amt_0')
               - g('auth_en') * g('auth_burn') * g('auth_amt'))
        assert bal >= 0, ("negative balance (inconsistent witness)", i, bal)
        zn[3] = SXA.blake3_hash([bal, g('bal_salt')])
        zn[4] = 3 if bal == 0 else 2
        en_y = g('xin_en_0') ^ g('auth_en')
        if g('height_ge_0') == 1 and en_y == 1:
            zn[7] = SXA.blake3_hash([g('yb_c_0'), g('yb_h_0'), g('yb_p_0'),
                                     g('yb_r_0'), g('yb_t_0')])
            zn[8] = g('yb_h_0')
        zn[9] = z[9]
        zn[10] = z[10] + g('uc_en_0') + g('uc_en_1')
        zn[11] = z[11] + 1
        zn[12] = SXA.blake3_hash([z[12], g('auth_hash')]) if g('auth_en') else z[12]
        zn[13] = z[13] + g('auth_amt') - g('auth_burn') * g('auth_amt')
        zn[14] = z[14] + g('auth_burn') * g('auth_amt')
        zn[15] = SXA.blake3_hash([z[9], g('height'), g('prev_block_hash'),
                                  txroot, g('block_ts')])
        zn[16] = g('height')
        zn[17] = g('block_ts')
        out.append(zn)
        z = zn
    return out


def _build_block(chain_id, txs, utxo_tree_in, slot_lookup=None, amount_lookup=None,
                addr_lookup=None,
                balance_in=0, v=2, tree_y=None, hash_y=0, in_spv=None,
                xout_tree_in=None, xin_tree_in=None, next_idx_in=None,
                height_y_in=0, bal_salt=0, imp_refs=None,
                height=0, auth_spv=None, block_hash=0, prev_height=0,
                block_ts=0, prev_ts=0):
    _strict_amt = amount_lookup is not None
    if amount_lookup is None:
        amount_lookup = {}
    else:
        amount_lookup = {(c, _canon_txid(t), i): a
                         for (c, t, i), a in amount_lookup.items()}
    _strict_addr = addr_lookup is not None
    if addr_lookup is None:
        addr_lookup = {}
    else:
        addr_lookup = {(c, _canon_txid(t), i): p
                      for (c, t, i), p in addr_lookup.items()}
    if tree_y is None:
        tree_y = int(0)
    else:
        tree_y = _to_fq(tree_y)
    if next_idx_in is None:
        _lv = utxo_tree_in['leaves'] if utxo_tree_in else {}
        next_idx_in = (max(int(x) for x in _lv.keys()) + 1) if _lv else 0

    for tx in txs:
        if not getattr(tx, "chain_id", ""):
            tx.chain_id = chain_id
            tx.txid = tx.compute_txid()

    def amt_of(src_chain, ref_txid, idx):
        _k = (src_chain, _canon_txid(ref_txid), idx)
        if _k in amount_lookup:
            return amount_lookup[_k]
        if _strict_amt:
            raise WitnessLookupMissing("amount_lookup", src_chain, _k[1], idx)
        return 0

    def pub_of(src_chain, ref_txid, idx):
        _k = (src_chain, _canon_txid(ref_txid), idx)
        if _k in addr_lookup:
            return addr_lookup[_k]
        if _strict_addr:
            raise WitnessLookupMissing("addr_lookup", src_chain, _k[1], idx)
        return b""

    xe, xn, _, _ = SXA.empty_trees()
    xo_in = xout_tree_in if xout_tree_in is not None else xe
    xi_in = xin_tree_in if xin_tree_in is not None else xn
    txroot_tree, txroot = _tx_tree_and_root(txs)
    _txids_fq = [SXA.fq_of(t.txid) for t in txs]
    _tx_paths = []
    for _j in range(len(_txids_fq)):
        _tj = SXA.build_tree_sparse(
            {_i: _txids_fq[_i] for _i in range(_j)}, SXA.TXDEPTH)
        _tx_paths.append(SXA.compute_path_sparse(_j, _tj))
    xo, xi, ut = xo_in, xi_in, utxo_tree_in
    vals_list = []
    roots_step = []
    sem_steps = []
    _b_step = int(int(balance_in))
    nxt_box = [int(int(next_idx_in))]
    slfn = _make_slot_fn(chain_id, utxo_tree_in, slot_lookup, nxt_box)
    cci_total = 0
    auth_mint_total = 0
    auth_burn_total = 0
    if int(hash_y) != 0 or int(height_y_in) != 0:
        raise ValueError(
            "hash_y/height_y must be 0 (they start at 0 for the block; only CCI steps roll them in the circuit)")
    height_y_run, hash_y_run = 0, 0
    cco_total = 0
    _ci = 0
    for j, tx in enumerate(txs):
        if getattr(tx, "is_burn", False):
            auth_burn_total += int((tx.auth or {}).get("payload", {}).get("amount", 0))
        elif getattr(tx, "is_mint", False):
            auth_mint_total += int((tx.auth or {}).get("payload", {}).get("amount", 0))
        o, uc, us, xin = _tx_preimages(chain_id, tx)
        out_amts = [o_.amount for o_ in tx.outputs if o_.dst != chain_id]
        uc_amts = [o_.amount for o_ in tx.outputs if o_.dst == chain_id]
        cco_total += sum(out_amts)
        us_amts = [amt_of(src, r, idx) for (r, idx, src) in us]
        xin_pre, xin_amts, xin_spv = [], [], []
        for (r, idx, src) in xin:
            xin_pre.append((elem_of(r), idx, chain_elem(src)))
            _a = amt_of(src, r, idx)
            xin_amts.append(_a)
            cci_total += _a
            if in_spv is not None:
                xin_spv.append(in_spv[_ci])
                _ci += 1
        ucreate_pre = [(t, idx, a,
                        tx.outputs[idx].addr,
                        dst_elem(tx.outputs[idx].dst))
                       for (t, idx), a in zip(uc, uc_amts)]
        uspend_pre = [(r, idx, a, chain_elem(src))
                      for (r, idx, src), a in zip(us, us_amts)]
        uc_slots = [slfn(chain_id, t, idx, a)
                    for (t, idx), a in zip(uc, uc_amts)]
        us_slots = [slfn(src, r, idx, a)
                    for (r, idx, src), a in zip(us, us_amts)]
        tx_path = _tx_paths[j]
        a_elems = auth_elems(tx.auth)
        if getattr(tx, "is_burn", False):
            a_en, a_burn = 1, 1
            a_amt = int((tx.auth or {}).get("payload", {}).get("amount", 0))
        elif getattr(tx, "is_mint", False):
            a_en, a_burn = 1, 0
            a_amt = int((tx.auth or {}).get("payload", {}).get("amount", 0))
        else:
            a_en, a_burn, a_amt = 0, 0, 0
        if WITNESS_BACKEND == "rust":
            _outs = [x for x in tx.outputs if x.dst != chain_id]
            _ucs = [x for x in tx.outputs if x.dst == chain_id]
            sem_steps.append({
                "tx_chain": chain_id,
                "out_pre": [[fq_to_hex(elem_of(tx.txid)), x.dst, int(x.amount),
                             recipient_to_json(x.addr)] for x in _outs],
                "in_pre": [[fq_to_hex(r), int(idx), src] for (r, idx, src) in xin],
                "in_amts": [fq_to_hex(a) for a in xin_amts],
                "uspend_pre": [[fq_to_hex(r), int(idx), int(a), src]
                               for (r, idx, src), a in zip(us, us_amts)],
                "us_slots": [int(s) for s in us_slots],
                "ucreate_pre": [[fq_to_hex(t), int(idx), int(a),
                                 recipient_to_json(x.addr), x.dst]
                                for (t, idx), a, x in zip(uc, uc_amts, _ucs)],
                "uc_slots": [int(s) for s in uc_slots],
                "tx_path": {"sibs": [fq_to_hex(x) for x in tx_path[0]],
                            "bits": [int(b) for b in tx_path[1]]},
                "in_spv": ([_spv_json(xin_spv[0])] if xin_spv else []),
                "auth_spv": _spv_json(auth_spv[j] if auth_spv else None),
                "auth_en": int(a_en), "auth_amt": int(a_amt),
                "auth_burn": int(a_burn),
                "auth_elems": [fq_to_hex(x) for x in a_elems],
                "auth_hash": fq_to_hex(int(auth_hash_of(tx.auth))),
                "txid_self": fq_to_hex(int(elem_of(tx.txid))),
                "tx_ts": int(getattr(tx, "ts", 0) or 0),
                "bal_plain": int(_b_step),
                "bal_salt": fq_to_hex(int(bal_salt)),
                "height": int(height),
                "block_ts": int(block_ts),
                "prev_block_hash": fq_to_hex(int(block_hash)),
            })
            _b_step += ((int(xin_amts[0]) if xin_amts else 0)
                        - (int(out_amts[0]) if out_amts else 0)
                        + a_en * (1 - a_burn) * a_amt
                        - a_en * a_burn * a_amt)
        else:
            vals, xo, xi, ut = SXA.make_tx_vals(
                xo, xi, ut, o, xin_pre, ucreate_pre, uspend_pre,
                uc_slots=uc_slots, us_slots=us_slots,
                in_amts=xin_amts, tx_path=tx_path,
                in_spv=(xin_spv or None),
                auth_en=a_en, auth_amt=a_amt, auth_burn=a_burn,
                txid_self=elem_of(tx.txid), tx_chain=chain_elem(chain_id),
                auth_hash=auth_hash_of(tx.auth),
                auth_elems=a_elems, tx_ts=int(getattr(tx, "ts", 0) or 0),
                auth_spv=(auth_spv[j] if auth_spv else None))
            if int(vals.get('xin_en_0', int(0))) or int(vals.get('auth_en', int(0))):
                _yh = int(vals.get('yb_h_0', int(0)))
                _ge = 1 if _yh >= height_y_run else 0
                vals['height_ge_0'] = int(_ge)
                if _ge:
                    height_y_run = _yh
                    hash_y_run = SXA.blake3_hash([vals['yb_c_0'], vals['yb_h_0'],
                                                    vals['yb_p_0'], vals['yb_r_0'],
                                                    vals['yb_t_0']])
            vals_list.append(vals)
            roots_step.append((xo['root'], xi['root'], ut['root']))
    if WITNESS_BACKEND == "rust":
        vals_list, xo, xi, ut, roots_step = _witness_rust(
            sem_steps, xo_in, xi_in, utxo_tree_in)
    balance_final = (int(int(balance_in)) + cci_total - cco_total
                     + auth_mint_total - auth_burn_total)
    v_in = 2 if int(int(balance_in)) > 0 else 3
    v = 2 if balance_final > 0 else 3
    if WITNESS_BACKEND == "rust":
        assert _b_step == int(int(balance_final)), (
            "per-step balance evolution does not match the end state", _b_step, balance_final)
    else:
        _b = int(int(balance_in))
        for _v in vals_list:
            _v['bal_plain'] = int(_b)
            _v['bal_salt'] = int(bal_salt)
            _v['height'] = int(height)
            _v['block_ts'] = int(block_ts)
            _v['prev_block_hash'] = int(block_hash)
            _d = (int(_v.get('xin_en_0', 0)) * int(_v.get('xin_amt_0', 0))
                  - int(_v.get('xout_en_0', 0)) * int(_v.get('xout_amt_0', 0))
                  + int(_v.get('auth_en', 0)) * (1 - int(_v.get('auth_burn', 0)))
                    * int(_v.get('auth_amt', 0))
                  - int(_v.get('auth_en', 0)) * int(_v.get('auth_burn', 0))
                    * int(_v.get('auth_amt', 0)))
            _b += _d
        assert _b == int(int(balance_final)), (
            "per-step balance evolution does not match the end state", _b, balance_final)
    z0 = [xo_in['root'], xi_in['root'], utxo_tree_in['root'],
          SXA.blake3_hash([int(balance_in), int(bal_salt)]), int(v_in),
          SXA.build_tree_sparse({}, SXA.TXDEPTH)['root'],
          tree_y, int(0), int(height_y_in), chain_elem(chain_id), int(next_idx_in),
          int(0),
          int(0),
          int(0), int(0),
          int(int(block_hash)), int(int(prev_height)), int(int(prev_ts)), xo_in['root']]
    states = _state_chain(z0, vals_list, roots_step,
                          [SXA.fq_of(t.txid) for t in txs])
    return z0, vals_list, xo, xi, ut, balance_final, v, roots_step, states


def prove(header: dict, txs, witness: dict, utxo_tree_in, slot_lookup=None,
          amount_lookup=None, addr_lookup=None,
          balance_in=0, v=2, tree_y=None, hash_y=0,
          in_spv=None, cci_refs=None,
          xout_tree_in=None, xin_tree_in=None, next_idx_in=None,
          bal_salt=0, auth_spv=None, prev_ts=0) -> dict:
    chain_id = header["chain_id"]
    z0, vals_list, xo, xi, ut, balance_final, v, _roots, states = _build_block(
        chain_id, txs, utxo_tree_in, slot_lookup, amount_lookup, addr_lookup,
        balance_in=balance_in, v=v, tree_y=tree_y, hash_y=hash_y, in_spv=in_spv,
        xout_tree_in=xout_tree_in, xin_tree_in=xin_tree_in,
        next_idx_in=next_idx_in, bal_salt=bal_salt, imp_refs=cci_refs,
        height=int(header["height"]), auth_spv=auth_spv,
        block_hash=slot_hex(str(header.get("prev") or ZERO_HEX)),
        prev_height=max(0, int(header["height"]) - 1),
        block_ts=int(header.get("ts", 0)),
        prev_ts=int(prev_ts))
    r_out, r_in, r_ut = xo['root'], xi['root'], ut['root']
    txroot = SXA.tx_tree_root([SXA.fq_of(t.txid) for t in txs])
    tree_y = z0[6]
    height_y_run, hash_y_run = 0, int(0)
    for _v in vals_list:
        if int(_v.get('xin_en_0', 0)) or int(_v.get('auth_en', 0)):
            _yh = int(_v.get('yb_h_0', int(0)))
            if _yh >= height_y_run:
                height_y_run = _yh
                hash_y_run = SXA.blake3_hash([_v['yb_c_0'], _v['yb_h_0'],
                                             _v['yb_p_0'], _v['yb_r_0'],
                                             _v['yb_t_0']])
    _nuc = sum(int(_v.get('uc_en_0', 0)) + int(_v.get('uc_en_1', 0))
               for _v in vals_list)
    _auth_acc = int(0)
    for _v in vals_list:
        if int(_v.get('auth_en', 0)):
            _auth_acc = blake3_hash([_auth_acc, _v['auth_hash']])

    pub_ins = compute_public_inputs(header, txs)
    pub_ins["xout_root"] = fq_to_hex(r_out)
    pub_ins["xin_root"] = fq_to_hex(r_in)
    pub_ins["utxo_root"] = fq_to_hex(r_ut)
    pub_ins["auth_root"] = fq_to_hex(r_out)
    pub_ins["balance"] = fq_to_hex(SXA.blake3_hash([int(balance_final), int(bal_salt)]))
    pub_ins["v"] = fq_to_hex(int(v))
    pub_ins["txroot"] = fq_to_hex(txroot)
    _ty = _to_fq(tree_y)
    pub_ins["tree_y"] = fq_to_hex(_ty)
    pub_ins["hash_y"] = fq_to_hex(hash_y_run)
    pub_ins["height_y"] = fq_to_hex(int(height_y_run))
    pub_ins["chain_id"] = fq_to_hex(chain_elem(chain_id))
    pub_ins["next_idx"] = fq_to_hex(int(int(z0[10]) + _nuc))
    pub_ins["tx_count"] = fq_to_hex(int(len(txs)))

    pub_ins["auth_acc"] = fq_to_hex(_auth_acc)
    _bc, _nn = block_auth_commit(txs)
    pub_ins["auth_nonces"] = _nn
    _I_MS = SXA.STATE_NAMES.index("auth_mint_sum")
    _I_BS = SXA.STATE_NAMES.index("auth_burn_sum")
    _auth_mint_sum = int(int(z0[_I_MS]) + sum(
        int(_v.get('auth_amt', 0)) * (1 - int(_v.get('auth_burn', 0)))
        for _v in vals_list))
    _auth_burn_sum = int(int(z0[_I_BS]) + sum(
        int(_v.get('auth_amt', 0)) * int(_v.get('auth_burn', 0))
        for _v in vals_list))
    _final_state = {
        "xout_root": r_out, "xin_root": r_in, "auth_root": r_out, "utxo_root": r_ut,
        "balance": SXA.blake3_hash([int(balance_final), int(bal_salt)]),
        "v": int(v), "txroot": txroot, "tree_y": _ty,
        "hash_y": hash_y_run, "height_y": int(height_y_run),
        "chain_id": chain_elem(chain_id), "next_idx": int(int(z0[10]) + _nuc),
        "tx_count": int(len(txs)), "auth_acc": _auth_acc,
        "auth_mint_sum": int(int(_auth_mint_sum)),
        "auth_burn_sum": int(int(_auth_burn_sum)),
        "block_hash": int.from_bytes(block_header_hash(
            {"chain_id": chain_id, "height": int(header["height"]),
             "prev": str(header.get("prev") or ZERO_HEX),
             "txroot": str(header["txroot"]), "ts": int(header.get("ts", 0))}),
            "little"),
        "prev_height": int(int(header["height"])),
        "prev_ts": int(int(header.get("ts", 0))),
    }
    pub_ins["block_hash"] = fq_to_hex(int(_final_state["block_hash"]))
    pub_ins["prev_height"] = fq_to_hex(int(_final_state["prev_height"]))
    pub_ins["prev_ts"] = fq_to_hex(int(_final_state["prev_ts"]))
    pub_ins["auth_mint_total"] = int(_auth_mint_sum)
    pub_ins["auth_burn_total"] = int(_auth_burn_sum)
    pub_ins["auth_mint_sum"] = fq_to_hex(_auth_mint_sum)
    pub_ins["auth_burn_sum"] = fq_to_hex(_auth_burn_sum)

    if not NEED_SNARK:
        obj = {"backend": "pub-ins-only", "public_inputs": pub_ins,
               "z0": [fq_to_hex(int(x)) for x in z0],
               "witness_digest": blake3_bytes_hex(canonical(witness))}
        return obj
    obj = {"backend": BACKEND, "public_inputs": pub_ins,
           "z0": [fq_to_hex(int(x)) for x in z0],
           "witness_digest": blake3_bytes_hex(canonical(witness))}
    if BACKEND == "binius64":
        zn_hex = [ZE._hex32(int(_final_state[nm])) for nm in SXA.STATE_NAMES]
        payload = ZE.export_block(vals_list, z0, zn_hex, circuit_id=CIRCUIT_ID,
                                  states=states)
        payload["chip"] = True
        _exe = ZE.require_exe(ZK_EXE)
        proof = ZE.cli_prove(_exe, payload)
        if not proof.get("ok"):
            raise RuntimeError(f"zk prove failed: {proof.get('msg')}")
        _got_zn = [int.from_bytes(bytes.fromhex(h), "little") for h in (proof.get("zn") or [])]
        _want_zn = [int.from_bytes(bytes.fromhex(h), "little") for h in zn_hex]
        if _got_zn != _want_zn:
            raise RuntimeError("the zn returned by zk does not match the expected local end state")
        if len(_got_zn) >= SXA.Z_LEN:
            _i_ms = SXA.STATE_NAMES.index("auth_mint_sum")
            _i_bs = SXA.STATE_NAMES.index("auth_burn_sum")
            if _got_zn[_i_ms] != int(_auth_mint_sum) or _got_zn[_i_bs] != int(_auth_burn_sum):
                raise RuntimeError(
                    f"net amounts do not match the circuit end state: zn[{_got_zn[_i_ms]},{_got_zn[_i_bs]}] vs "
                    f"recomputed[{int(_auth_mint_sum)},{int(_auth_burn_sum)}]")
            _ms, _bs = int(_got_zn[_i_ms]), int(_got_zn[_i_bs])
            pub_ins["auth_mint_sum"] = fq_to_hex(_ms)
            pub_ins["auth_burn_sum"] = fq_to_hex(_bs)
            pub_ins["auth_mint_total"] = _ms
            pub_ins["auth_burn_total"] = _bs
        obj["snark"] = {"proof_b64": proof.get("proof_b64") or "",
                        "vk_digest": proof.get("vk_digest") or "",
                        "circuit_digest": proof.get("circuit_digest") or "",
                        "num_steps": proof["num_steps"],
                        "z0_hex": payload["z0"], "zn": zn_hex,
                        "circuit_id": CIRCUIT_ID,
                        "params": payload["params"],
                        "mode": proof.get("mode") or "",
                        "n_chips": int(proof.get("n_chips") or 0),
                        "chunks": proof.get("chunks") or [],
                        "zk_exe": _exe}
        _p0 = proof.get("proof_b64") or ""
        if not _p0 and (proof.get("chunks") or []):
            _p0 = (proof["chunks"][0].get("proof_b64") or "")
        obj["proof"] = _p0[:32]
    else:
        _bh_d = block_header_hash_hex(
            {k: header[k] for k in ("chain_id", "height", "prev", "txroot", "ts")})
        obj["proof"] = blake3_bytes_hex(b"dummy-proof" + bytes.fromhex(_bh_d))
    return obj


def _verify_rust(proof_obj: dict) -> bool:
    s = proof_obj.get("snark")
    if not s or "proof_b64" not in s:
        return False

    def _le(h):
        return int.from_bytes(bytes.fromhex(h), "little")

    _z0l = s.get("z0_hex") or []
    if len(_z0l) < SXA.Z_LEN:
        return False
    if _le(_z0l[SXA.STATE_NAMES.index("tx_count")]) != 0:
        _vlog("FAIL z0.tx_count != 0 (the tx counter must start at 0, otherwise point 9's _first gating breaks)")
        return False
    if _le(_z0l[SXA.STATE_NAMES.index("txroot")]) != int(SXA.EMPTY_TX_ROOT):
        _vlog("FAIL z0.txroot != empty-tree root (this block's tx tree must start empty)")
        return False
    for _nm in ("auth_acc", "auth_mint_sum", "auth_burn_sum"):
        if _le(_z0l[SXA.STATE_NAMES.index(_nm)]) != 0:
            _vlog(f"FAIL z0.{_nm} != 0 (the accumulator must start at 0)")
            return False
    try:
        _z0_bh = _le(_z0l[SXA.STATE_NAMES.index("block_hash")])
        _z0_pn = _le(_z0l[SXA.STATE_NAMES.index("prev_height")])
        _want_pn = slot_hex(str(proof_obj["public_inputs"]["prev_height"]))
    except (KeyError, TypeError, ValueError, IndexError):
        _vlog("FAIL cannot parse z0.block_hash/prev_height or the matching pub_ins element")
        return False
    if _z0_pn != max(0, _want_pn - 1):
        _vlog(f"FAIL z0.prev_height={_z0_pn} != prev_height-1={max(0, _want_pn - 1)}")
        return False

    _cid = str(s.get("circuit_id") or CIRCUIT_ID)
    if _cid != CIRCUIT_ID:
        _vlog(f"FAIL circuit_id: the proof declares {_cid!r}, this node has {CIRCUIT_ID!r}"
              " (the prover may not choose the circuit)")
        return False
    _n = int(s.get("num_steps") or 0)
    if _n <= 0:
        return False
    _cd = ZE.circuit_digest(_cid, _n)
    if str(s.get("circuit_digest") or "") != _cd:
        _vlog(f"FAIL circuit_digest: proof {s.get('circuit_digest')!r} != locally recomputed {_cd}")
        return False

    _zn = s.get("zn") or []
    if len(_zn) != SXA.Z_LEN:
        _vlog("FAIL zn has the wrong length")
        return False

    _exe = ZE.require_exe(ZK_EXE)
    _vkd = str(s.get("vk_digest") or "")
    if not _vkd:
        _vlog("FAIL vk_digest is missing (missing means rejected; a prover may not drop the field to skip the size binding)")
        return False
    _chunks = s.get("chunks") or []
    _mode = str(s.get("mode") or "")
    _nchips = int(s.get("n_chips") or 0)
    from . import zk_binius as ZB
    _nc_eff = _nchips or 1
    try:
        if not _chunks:
            _ma, _ca = ZB.cli_stats_chip(_exe, _n, _nc_eff)
            _want_vkd = ZB.vk_digest_chip(_cid, _n, _ma, _ca)
            if _vkd != _want_vkd:
                _vlog(f"FAIL vk_digest does not match the local circuit size: "
                      f"{_vkd[:12]}… != {_want_vkd[:12]}…")
                return False
        else:
            _last = _chunks[-1]
            _ln = int(_last.get("num_steps") or 0)
            _lnk = int(_last.get("n_chips") or 0) or _nc_eff
            if _ln <= 0:
                _vlog("FAIL invalid step count in the last shard")
                return False
            _lma, _lca = ZB.cli_stats_chip(_exe, _ln, _lnk)
            if _vkd != ZB.vk_digest_chip(_cid, _n, _lma, _lca):
                _vlog("FAIL top-level vk_digest does not match the local circuit size")
                return False
            for _i, _c in enumerate(_chunks):
                _cn = int(_c.get("num_steps") or 0)
                _cnk = int(_c.get("n_chips") or 0) or _nc_eff
                _ccd = str(_c.get("circuit_digest") or "")
                _cvd = str(_c.get("vk_digest") or "")
                if _cn <= 0 or not _ccd or not _cvd:
                    _vlog(f"FAIL shard {_i} is missing digest fields (missing means rejected)")
                    return False
                if _ccd != ZE.circuit_digest(_cid, _cn):
                    _vlog(f"FAIL shard {_i} circuit_digest does not match this node")
                    return False
                _ma, _ca = ZB.cli_stats_chip(_exe, _cn, _cnk)
                if _cvd != ZB.vk_digest_chip(_cid, _cn, _ma, _ca):
                    _vlog(f"FAIL shard {_i} vk_digest does not match the local circuit size")
                    return False
    except Exception as _e:
        _vlog(f"FAIL local digest recomputation failed: {type(_e).__name__}: {_e}")
        return False
    _kw = dict(circuit_id=_cid, circuit_digest=_cd, vk_digest=_vkd, zn=_zn,
               chunks=_chunks, mode=_mode, n_chips=_nchips)
    ver = ZE.cli_verify(_exe, s["proof_b64"], "", s["z0_hex"], _n, **_kw)
    if not ver.get("ok"):
        _vlog(f"FAIL SNARK: {ver.get('msg')}")
        return False

    pub_ins = proof_obj["public_inputs"]

    def _le_hex(h):
        return int.from_bytes(bytes.fromhex(h), "little")

    zn = ver.get("zn", [])
    if len(zn) != SXA.Z_LEN:
        return False
    want = [_le_hex(pub_ins[n]) for n in SXA.STATE_NAMES]
    got = [_le(zn[k]) for k in range(SXA.Z_LEN)]
    if want != got:
        return False
    if _le(s["z0_hex"][CHAIN_IDX]) != _le_hex(pub_ins["chain_id"]):
        return False
    return True


def _vlog(m: str):
    try:
        with open("/tmp/verify_dbg.log", "a") as _f:
            _f.write(m + "\n")
    except Exception:
        pass


def verify(proof_obj: dict, header: dict) -> bool:
    if proof_obj.get("backend") == "pub-ins-only":
        return False
    try:
        pub_ins = proof_obj["public_inputs"]
        _bh = block_header_hash_hex(
            {k: header[k] for k in ("chain_id", "height", "prev", "txroot", "ts")})

        if pub_ins["chain_id"] != fq_to_hex(chain_elem(header["chain_id"])):
            _vlog("FAIL@603 chain_id pub_ins=%r hdr=%r" % (pub_ins.get("chain_id"), header.get("chain_id")))
            return False
        _bh_want = block_header_hash(
            {"chain_id": str(header["chain_id"]),
             "height": int(header["height"]),
             "prev": str(header.get("prev") or ZERO_HEX),
             "txroot": str(header["txroot"]),
             "ts": int(header.get("ts", 0))})
        _bh_want_i = int.from_bytes(_bh_want, "little")
        if "block_hash" not in pub_ins or \
                pub_ins["block_hash"] != _bh_want.hex():
            _vlog("FAIL@604b block_hash pub_ins=%r recomputed=%x"
                  % (pub_ins.get("block_hash"), _bh_want_i))
            return False
        if "prev_height" not in pub_ins or \
                slot_hex(pub_ins["prev_height"]) != int(header["height"]):
            _vlog("FAIL@604c prev_height pub_ins=%r hdr.height=%r"
                  % (pub_ins.get("prev_height"), header.get("height")))
            return False
        if "prev_ts" not in pub_ins or \
                slot_hex(pub_ins["prev_ts"]) != int(header.get("ts", 0)):
            _vlog("FAIL@604d prev_ts pub_ins=%r hdr.ts=%r"
                  % (pub_ins.get("prev_ts"), header.get("ts")))
            return False
        if pub_ins["txroot"] != header["txroot"]:
            _vlog("FAIL@613 txroot pub_ins=%r hdr=%r" % (pub_ins.get("txroot"), header.get("txroot")))
            return False
        for _k in ("xout_root", "xin_root", "utxo_root"):
            if _k not in pub_ins:
                _vlog("FAIL@619 missing %s" % _k); return False
            try:
                int(pub_ins[_k], 16)
            except (ValueError, TypeError):
                _vlog("FAIL@619 format %s=%r" % (_k, pub_ins.get(_k))); return False
        for _k in ("balance", "v", "txroot", "tree_y", "hash_y", "height_y",
                   "chain_id", "next_idx", "auth_acc",
                   "auth_mint_sum", "auth_burn_sum"):
            if _k not in pub_ins:
                _vlog("FAIL@629 missing %s" % _k); return False
            try:
                int(pub_ins[_k], 16)
            except (ValueError, TypeError):
                _vlog("FAIL@629 format %s=%r" % (_k, pub_ins.get(_k))); return False
        if slot_hex(pub_ins["v"]) not in (2, 3):
            _vlog("FAIL@636 v=%r" % pub_ins.get("v")); return False
        _be = str(proof_obj.get("backend") or "").lower()
        if _be == "binius64":
            _r = _verify_rust(proof_obj)
            if not _r:
                _vlog("FAIL@638 _verify_rust=False")
            return _r
        if _be == "python-noproof" and \
                os.environ.get("POC_ALLOW_NOPROOF", "") not in ("", "0", "false", "False"):
            expect = blake3_bytes_hex(b"dummy-proof" + bytes.fromhex(_bh))
            _ok = proof_obj["proof"] == expect
            if not _ok:
                _vlog("FAIL@642 placeholder dummy mismatch")
            return _ok
        _vlog("FAIL@644 rejecting an unknown/disabled proving backend backend=%r"
              " (outside binius64, python-noproof is only allowed with POC_ALLOW_NOPROOF=1)" % _be)
        return False
    except Exception as _e:
        _vlog("EXC@verify %r" % _e)
        return False
