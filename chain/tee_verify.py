
from zkcore import step_xaddr as SXA
from zkcore.merkle import root_from_path
from model import (chain_elem, elem_of, slot_hex,
                   canonical, fq_bytes, fq_to_bytes, fq_to_hex, fq_str, blake3_hash,
                   recipient_to_json, tx_tree_root_sparse, txid_elems_of_tx_dict,
                   xin_key, xout_key,
                   block_header_hash_hex, y_block_digest)
from secp256k1 import verify as _ecdsa_verify
from vstate import as_ledger

import os as _os
from zkcore.hashing import HASH_BYTES
HASH_HEX_LEN = HASH_BYTES * 2
ZERO_HEX = "00" * HASH_BYTES

_DIAG = _os.environ.get("POC_DIAG", "") not in ("", "0", "false", "False")

_AMT_MAX = 1 << 64


class TEEReject(Exception):
    pass



def to_plain(o):
    if o is None or isinstance(o, (bool, int, str)):
        return o
    if isinstance(o, (bytes, bytearray)):
        return bytes(o).hex()
    if isinstance(o, dict):
        return {str(k): to_plain(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [to_plain(v) for v in o]
    if hasattr(o, "to_json"):
        d = o.to_json()
        if hasattr(o, "is_mint"):
            d["is_mint"] = bool(o.is_mint)
            d["is_burn"] = bool(o.is_burn)
        return to_plain(d)
    raise TypeError(f"block_data contains a non-serializable type: {type(o).__name__}")



def _fqv(x):
    if isinstance(x, int):
        return x
    if isinstance(x, str):
        return slot_hex(x)
    return int(x)


def _khex(k) -> str:
    return k.lower() if isinstance(k, str) else k.hex()


def _ukey(cid: str, txid, idx: int) -> str:
    t = txid.hex() if isinstance(txid, (bytes, bytearray)) else str(txid)
    return f"{cid}|{t}|{int(idx)}"


def _auth_amt(tx) -> int:
    return int((getattr(tx, "auth", None) or {}).get("payload", {})
               .get("amount", 0))


_WARNED_HOST_STATE = False


def _warn_host_state():
    global _WARNED_HOST_STATE
    if _WARNED_HOST_STATE:
        return
    _WARNED_HOST_STATE = True
    print("[tee_verify] ⚠ no vstate passed; falling back to the host state for ledger replay -- "
          "this path does not cross-check utxo_root/xout_root/xin_root in the state (transaction level only);"
          "the enclave should always pass vstate", flush=True)


_WARNED_HOST_YPUB = False


def _warn_host_y_pubkey():
    global _WARNED_HOST_YPUB
    if _WARNED_HOST_YPUB:
        return
    _WARNED_HOST_YPUB = True
    print("[tee_verify] ⚠ no y_pubkey passed; falling back to the host snapshot state['y_pubkey'] -- "
          "on this path a prover could impersonate y with a self-signed key (host-side pre-check only)",
          flush=True)


def _check_y_auth(tx, chain_id, y_pubkey_hex, height, is_mint=None, is_burn=None,
                   w=None, ytree_self=None):
    auth = getattr(tx, "auth", None)
    if not auth or not auth.get("payload"):
        return "mint/burn transaction is missing the authorization (auth.payload absent)"
    p = auth["payload"]
    if p.get("chain_id") != chain_id:
        return (f"authorization chain id mismatch: payload.chain={p.get('chain_id')!r} "
                f"!= this chain {chain_id!r} (another chain's authorization used here)")
    if w is None:
        w = auth.get("spv") or {}
    if not w.get("h_sib") or not w.get("ybit_sib"):
        return ("the authorization has no on-chain proof (SPV): it must be written into the y ledger first,"
                "and x fetches the two-level SPV via /auth?hash= before producing a block")
    if not y_pubkey_hex:
        return "the state snapshot has no y_pubkey, cannot verify the y header signature of the authorization"
    try:
        from model import auth_elems as _ae
        leaf = blake3_hash([int(x) for x in _ae(auth)])
        r_y = root_from_path(leaf,
                             [int(int(x)) for x in w["h_sib"]],
                             [int(b) for b in w["h_bit"]])
        if int(r_y) != int(w["y_r"]):
            return "the authorization is not in that y block's root_y (the SPV path does not match root_y)"
        y_hdr = blake3_hash([int(int(w["y_c"])), int(int(w["y_h"])),
                             int(int(w["y_p"])), int(int(w["y_r"])),
                             int(int(w["y_t"]))])
        _idx = sum((1 << d) * int(b) for d, b in enumerate(w["ybit_bit"]))
        if _idx != int(w["y_h"]):
            return (f"y header slot does not match the height: path bits give {_idx} != y_h {w['y_h']}")
        r_tree = root_from_path(y_hdr,
                                [int(int(x)) for x in w["ybit_sib"]],
                                [int(b) for b in w["ybit_bit"]])
        _tyr = w.get("tree_y_root")
        if _tyr is not None and int(r_tree) != int(_tyr):
            return "the y header is not in the declared tree_y root (the SPV path contradicts itself)"
        if ytree_self is not None:
            _yh_i = int(w["y_h"])
            _rec = ytree_self.get(_yh_i)
            if _rec is None:
                return (f"authorization y height h{_yh_i} is not in the confirmed y prefix"
                        f" (the enclave has confirmed up to h{max(ytree_self) if ytree_self else -1}; "
                        f"x must backfill the contiguous y header range starting at the next block via y_chain_new)")
            if str(_rec).lower() != fq_to_hex(int(y_hdr)):
                return (f"authorization y header h{_yh_i} conflicts with the enclave's own records"
                        " (y rollback/fork)")
        _yt = w.get("y_tee") or {}
        _sig = str(_yt.get("sig") or "")
        if not _sig:
            return "the y header holding the authorization is unsigned (the y chain cannot be anchored)"
        _ymsg = y_block_digest({"chain_id": str(w.get("y_c_name") or ""),
                                "height": int(w["y_h"]),
                                "prev": fq_to_hex(int(w["y_p"])),
                                "root_y": fq_to_hex(int(w["y_r"])),
                                "ts": int(w["y_t"])})
        if not _ecdsa_verify(bytes.fromhex(y_pubkey_hex), _ymsg,
                             bytes.fromhex(_sig)):
            return "the y header signature holding the authorization does not verify (possible forged y block)"
    except Exception as e:
        return f"failed to parse/verify the authorization SPV: {type(e).__name__}: {e}"
    try:
        _exp = int(p.get("expiry_height", 0))
    except (TypeError, ValueError):
        return "invalid authorization expiry_height (not an integer)"
    if not (int(height) < _exp):
        return (f"authorization expired: block height {height} >= expiry_height {_exp}"
                " (expired authorizations cannot enter a block)")
    _op = p.get("op")
    _s_mint = (bool(tx.auth) and not tx.inputs) if is_mint is None else bool(is_mint)
    _s_burn = (bool(tx.auth) and not tx.outputs) if is_burn is None else bool(is_burn)
    if _s_mint and _op != "mint":
        return f"authorization op={_op!r} does not match a mint tx shape (expected 'mint')"
    if _s_burn and _op not in ("burn", "redeem"):
        return f"authorization op={_op!r} does not match a burn tx shape (expected 'burn'/'redeem')"
    return None


def snapshot_state(chain_id) -> dict:
    utxos = {}
    for k, u in chain_id.utxos.items():
        utxos[_ukey(k[0], k[1], k[2])] = {
            "chain_id": u.chain_id, "txid": u.txid.hex(), "index": int(u.index),
            "amount": int(u.amount),
            "addr": recipient_to_json(u.addr), "dst": u.dst, "slot": u.slot,
        }
    return {
        "bal_salt": int(getattr(chain_id, "bal_salt", 0)),
        "xout_seen": [_khex(k) for k in chain_id.xout_seen],
        "xin_seen": [[_khex(k), str(s)] for k, s in chain_id.xin_seen.items()],
        "utxos": utxos,
        "balance_in": int(chain_id.balance),
        "next_idx_in": int(chain_id.next_idx),
        "y_pubkey": (chain_id.y_pubkey.hex()
                     if getattr(chain_id, "y_pubkey", None) else None),
    }



def verify_block(chain_id, header, txs, state, in_spv=None, cci_src_txs=None,
                 tree_y=None, y_headers=None, y_tee=None, y_pubkey=None,
                 auth_spv=None,
                 last_verified=None, last_verified_height=None,
                 signed_hashes=None, vstate=None, last_ts=None,
                 ytree_self=None, advisory=False):

    _aspv = {}
    for _i, _t in enumerate(txs):
        _s = None
        if auth_spv and _i < len(auth_spv):
            _s = auth_spv[_i]
        if _s:
            try:
                _aspv[_t.txid.hex()] = _s
            except Exception:
                pass

    def _bad(msg):
        return (False, msg, None)

    _vs = vstate is not None
    if not _vs and not advisory:
        _warn_host_state()
    _claim_amt = {}

    if header.get("chain_id") != chain_id:
        return _bad(f"block header chain={header.get('chain_id')!r} does not match this chain {chain_id!r}")
    if not isinstance(header.get("height"), int) or header["height"] < 0:
        return _bad(f"invalid block header height: {header.get('height')!r}")
    if len(txs) > (1 << SXA.TXDEPTH):
        return _bad(f"point 0: tx count {len(txs)} exceeds the cap {1 << SXA.TXDEPTH}"
                    f" (=2^TXDEPTH; txroot covers only the first 2^TXDEPTH txs,"
                    f"the rest never enter the root => cannot sign)")
    txroot = (tx_tree_root_sparse([t.txid.hex() for t in txs]) if txs
              else ZERO_HEX)
    if header.get("txroot") != txroot:
        return _bad(f"point 1: recomputed txroot {txroot[:16]}... != header txroot "
                    f"{str(header.get('txroot'))[:16]}... (tx data does not match the block header)")
    _bh = block_header_hash_hex({"chain_id": chain_id,
                                 "height": int(header["height"]),
                                 "prev": header.get("prev"),
                                 "txroot": txroot,
                                 "ts": header.get("ts", 0)})
    if last_verified is not None or signed_hashes or not advisory:
        _lv = str(last_verified).lower() if last_verified else None
        _recent = {str(h).lower() for h in (signed_hashes or ())}
        _prev = str(header.get("prev") or "").lower()
        if _bh in _recent:
            pass
        elif _lv is None:
            if _prev != ZERO_HEX:
                return _bad(f"point 0b: the first block must be genesis (prev must be all zeros, got "
                            f"{_prev[:16]}...)")
            if int(header["height"]) != 0:
                return _bad(f"point 0b: an empty cursor must start at h0 (got h{int(header['height'])})")
        else:
            if _prev != _lv:
                return _bad(f"point 0b not contiguous: this block's prev {_prev[:16]}... != cursor block "
                            f"{_lv[:16]}... (x must feed from the next block the TEE has verified)")
            if last_ts is not None:
                try:
                    _hts = int(header.get("ts", 0))
                except (TypeError, ValueError):
                    return _bad(f"point 0c: invalid block header ts: {header.get('ts')!r}")
                if _hts <= int(last_ts):
                    return _bad(f"point 0c: timestamp is not strictly increasing: ts={_hts} <= previous block "
                                f"ts={int(last_ts)} (the circuit requires ts > prev_ts)")
            if last_verified_height is not None:
                _want = int(last_verified_height) + 1
                if int(header["height"]) != _want:
                    return _bad(f"point 0b: height not contiguous: this block h{int(header['height'])} "
                                f"!= cursor height+1 = h{_want} (same prev but the height jumped)")
    seen_txid = set()
    _led = as_ledger(vstate) if _vs else None
    if _vs:
        _used_auths = set()
    else:
        try:
            _used_auths = set((state.get("used_auths")) or ())
        except TypeError:
            return _bad("the state snapshot's used_auths has an invalid shape (expected a list of auth leaves)")
    _d_uadd, _d_udel, _d_xout, _d_xin, _d_auth = [], [], [], [], []
    for tx in txs:
        if getattr(tx, "chain_id", "") != chain_id:
            return _bad(f"tx chain={getattr(tx, 'chain_id', '')!r} does not match this chain")
        n_local_out = sum(1 for o in tx.outputs if o.dst == chain_id)
        n_cco = sum(1 for o in tx.outputs if o.dst != chain_id)
        if len(tx.inputs) > SXA.K_USPEND:
            return _bad(f"inputs per tx {len(tx.inputs)} > K_USPEND={SXA.K_USPEND}"
                        " (circuit arity: every input, CCI included, lands in us slots)")
        if n_local_out > SXA.K_UCREATE:
            return _bad(f"in-chain outputs per tx {n_local_out} > K_UCREATE={SXA.K_UCREATE}"
                        " (circuit arity)")
        if n_cco > SXA.K_OUT:
            return _bad(f"cross-chain outputs per tx {n_cco} > K_OUT={SXA.K_OUT} (circuit arity)")
        for o in tx.outputs:
            if not isinstance(o.amount, int) or o.amount <= 0:
                return _bad(f"point 5b: output amount must be a positive integer: {o.amount!r}"
                            f" ({tx.txid.hex()[:12]}..., same convention as chain.validate_tx)")
            if o.amount >= _AMT_MAX:
                return _bad(f"point 5c: output amount >= 2^64: {o.amount}"
                            f" (same bound as the circuit assert_range64(uc_amt))")
            if not o.dst:
                return _bad(f"point 4b: output dst (destination chain) must not be empty"
                            f" ({tx.txid.hex()[:12]}..., same convention as chain.validate_tx)")
        _is_cci = any(i.src_chain != chain_id for i in tx.inputs)
        if _is_cci or n_cco:
            if _is_cci and n_cco:
                return _bad("point 4b: pass-through is forbidden: a cross-chain input (CCI) and a cross-chain output (CCO)"
                            "must not share a tx (the CCI must land as a local UTXO first)")
            if _is_cci:
                if any(i.src_chain == chain_id for i in tx.inputs):
                    return _bad("point 4b: a cross-chain input (CCI) and an in-chain input must not share a tx"
                                " (circuit claim step xin_en=1 => all us slots are 0)")
                if len(tx.inputs) != SXA.K_IN or len(tx.outputs) != SXA.K_OUT:
                    return _bad(f"point 4b: a cross-chain tx must be {SXA.K_IN}_in/{SXA.K_OUT}_out"
                                f" (CCI is strictly one-to-one; got {len(tx.inputs)}_in/"
                                f"{len(tx.outputs)}_out)")
                if tx.outputs[0].dst != chain_id:
                    return _bad("point 4b: the CCI output must be a UTXO on this chain (pass-through is forbidden)")
            else:
                if any(i.src_chain != chain_id for i in tx.inputs):
                    return _bad("point 4b: every input of a cross-chain output (CCO) must be a UTXO on this chain")
                if len(tx.inputs) != SXA.K_IN or len(tx.outputs) != SXA.K_OUT:
                    return _bad(f"point 4b: a cross-chain tx must be {SXA.K_IN}_in/{SXA.K_OUT}_out"
                                f" (CCO is strictly one-to-one; got {len(tx.inputs)}_in/"
                                f"{len(tx.outputs)}_out)")
            if any(int(o.amount) <= 0 for o in tx.outputs):
                return _bad("point 4b: a cross-chain tx output amount must be > 0")
        _is_mint = bool(tx.auth) and not tx.inputs
        _is_burn = bool(tx.auth) and not tx.outputs
        if not tx.inputs or not tx.outputs:
            if not tx.auth:
                return _bad("point 9: a mint/burn tx is missing the y authorization signature"
                            " (shapes with no inputs or no outputs require a y authorization; same convention as chain)")
            if not tx.inputs and not tx.outputs:
                return _bad("point 9: a mint/burn tx cannot have neither inputs nor outputs")
        if tx.auth:
            _ypk = y_pubkey if y_pubkey else state.get("y_pubkey")
            if not y_pubkey:
                _warn_host_y_pubkey()
            _e = _check_y_auth(tx, chain_id, _ypk, header.get("height"),
                               is_mint=_is_mint, is_burn=_is_burn,
                               w=_aspv.get(getattr(tx, "txid", None).hex()
                                           if getattr(tx, "txid", None) else None),
                               ytree_self=ytree_self)
            if _e:
                return _bad(f"point 9: {_e}")
            if not (_is_mint or _is_burn):
                return _bad("point 9: a non-mint/burn tx must not carry an authorization (inputs plus outputs plus auth)"
                            "-- the circuit would treat it as an extra value source while the chain layer ignores it; the two diverge")
            if _is_mint and len(tx.outputs) != 1:
                return _bad(f"point 9: a mint tx must have exactly 1 output (circuit uc_en_1..n is always 0): "
                            f"got {len(tx.outputs)} => split it into several mint txs")
            if _is_burn and len(tx.inputs) != 1:
                return _bad(f"point 9: a burn tx must have exactly 1 input (circuit us_en_1..n is always 0): "
                            f"got {len(tx.inputs)} => split it into several burn txs")
        if _is_mint or _is_burn:
            _a_amt = (tx.auth.get("payload") or {}).get("amount")
            if not isinstance(_a_amt, int) or _a_amt <= 0:
                return _bad(f"point 9: authorized amount must be a positive integer: {_a_amt!r}")
            if _a_amt >= _AMT_MAX:
                return _bad(f"point 5c: authorized amount >= 2^64: {_a_amt}"
                            f" (same bound as the circuit assert_range64(auth_amt))")
            try:
                from model import auth_hash_of as _ah
                _leaf = fq_to_hex(_ah(tx.auth)).lower()
                if _vs:
                    if _led.has_auth(_leaf):
                        return _bad(f"point 9b: authorization already used (auth_hash replay): {_leaf[:16]}..."
                                    " (one authorization must not be used twice)")
                    _led.add_auth(_leaf)
                else:
                    if _leaf in _used_auths:
                        return _bad(f"point 9b: authorization already used (auth_hash replay): {_leaf[:16]}..."
                                    " (one authorization must not be used twice)")
                    _used_auths.add(_leaf)
                _d_auth.append(_leaf)
            except Exception as _e:
                return _bad(f"point 9b: failed to compute the auth leaf: {type(_e).__name__}: {_e}")
        try:
            if tx.txid != tx.compute_txid():
                return _bad(f"txid self-check mismatch: {tx.txid.hex()[:12]}..."
                            " (structural fields were tampered with)")
        except Exception as e:
            return _bad(f"txid recompute failed ({e}): structural fields tampered with or the shape is out of bounds")
        if tx.txid.hex() in seen_txid:
            return _bad(f"duplicate txid inside the block: {tx.txid.hex()[:12]}...")
        seen_txid.add(tx.txid.hex())

    claims, _seen = [], set()
    for tx in txs:
        for i in tx.inputs:
            if i.src_chain != chain_id:
                _k = (i.ref_txid, int(i.index), i.src_chain)
                if _k not in _seen:
                    _seen.add(_k)
                    claims.append(_k)
    in_spv = list(in_spv or [])
    cci_src_txs = list(cci_src_txs or [])
    if len(in_spv) != len(claims) or len(cci_src_txs) != len(claims):
        return _bad(f"CCI witness count does not match the claims: claims={len(claims)} "
                    f"in_spv={len(in_spv)} src_txs={len(cci_src_txs)}")
    if tree_y not in (None, ""):
        return _bad("the TEE does not accept a host-supplied tree_y (the y anchor comes only from y header signatures, see point 6b)")
    if claims and not (y_headers and y_tee and y_pubkey):
        return _bad("a CCI block is missing the y header signature anchor (y_headers + y_tee + y_pubkey)"
                    "-- tree_y is not the TEE's trust root")
    tree_y_fq = int(0)
    _new_yheads = []

    height_y_run, hash_y_run = 0, int(0)
    for ci, (w, src_tx) in enumerate(zip(in_spv, cci_src_txs)):
        ref, index, src = claims[ci]
        try:
            elems = [_fqv(e) for e in txid_elems_of_tx_dict(src_tx)]
        except Exception as e:
            return _bad(f"failed to parse the source tx: {e}")
        if elems != [_fqv(e) for e in w["src_elems"]]:
            return _bad(f"point 7: in_spv.src_elems does not match the source tx body"
                        f"(CCI#{ci} {src}/{ref.hex()[:12]})")
        if fq_to_bytes(blake3_hash(elems)) != ref:
            return _bad(f"point 7: source txid recompute mismatch: {ref.hex()[:12]}..."
                        " (the import amount is not bound to a real source CCO tx)")
        if str(src_tx.get("chain_id", "")) != src:
            return _bad(f"point 7: source tx chain={src_tx.get('chain_id')!r} != "
                        f"declared source chain {src!r} (CCI#{ci})")
        try:
            _src_out = src_tx["out"][index]
        except Exception:
            return _bad(f"point 7: source tx has no output index={index} (CCI#{ci})")
        if str(_src_out.get("dst", "")) != chain_id:
            return _bad(f"point 7: source output dst={_src_out.get('dst')!r} is not this chain "
                        f"{chain_id!r} (CCI#{ci}: a local output cannot be imported as a cross-chain output)")
        try:
            amt_src = int(_src_out["amount"])
        except Exception:
            return _bad(f"point 7: source tx has no output index={index} (CCI#{ci})")
        _claim_amt[(src, ref.hex(), int(index))] = amt_src
        if not _vs:
            u = state.get("utxos", {}).get(_ukey(src, ref, index))
            if u is None:
                return _bad(f"point 7: the imported UTXO referenced by the CCI does not exist: "
                            f"{src}/{ref.hex()[:12]}:{index} (a cross-chain UTXO that was never verified twice)")
            if int(u["amount"]) != amt_src:
                return _bad(f"point 7: import amount {u['amount']} != source CCO output amount {amt_src}"
                            f" (CCI#{ci}, over-minting defence)")
        r1 = root_from_path(elem_of(ref),
                            [_fqv(s) for s in w["tx_sib"]],
                            [int(b) for b in w["tx_bit"]])
        if r1 != _fqv(w["t"]):
            return _bad(f"point 7: Level-1 SPV mismatch: the source tx is not in the source block txroot (CCI#{ci})")
        leaf2 = blake3_hash([_fqv(w["c"]), _fqv(w["h"]), _fqv(w["p"]),
                               _fqv(w["t"]), _fqv(w["k"])])
        r2 = root_from_path(leaf2,
                            [_fqv(s) for s in w["h_sib"]],
                            [int(b) for b in w["h_bit"]])
        if r2 != _fqv(w["y_r"]):
            return _bad(f"point 7: Level-2 SPV mismatch: the source header is not in root_y (CCI#{ci})")
        if y_headers is not None or y_tee is not None:
            try:
                _yh_s = (y_headers or [])[ci]
                _ys = (y_tee or [])[ci]
            except (IndexError, TypeError):
                return _bad(f"y_headers/y_tee are not aligned with the claims (CCI#{ci})")
            _sig_hex = str((_ys or {}).get("sig") or "") \
                if isinstance(_ys, dict) else ""
            if not isinstance(_yh_s, dict) or not _sig_hex:
                return _bad(f"point 6b: missing y header signature (CCI#{ci})")
            if not y_pubkey:
                return _bad("point 6b: verifying the y header signature needs y's public key"
                            " (the enclave has no y.addr configured; it is already reported in the metrics)")
            try:
                _same_hdr = (
                    chain_elem(str(_yh_s["chain_id"])) == _fqv(w["y_c"])
                    and int(_yh_s["height"]) == int(_fqv(w["y_h"]))
                    and slot_hex(str(_yh_s["prev"])) == _fqv(w["y_p"])
                    and slot_hex(str(_yh_s["root_y"])) == _fqv(w["y_r"])
                    and int(_yh_s["ts"]) == int(_fqv(w["y_t"])))
            except Exception as e:
                return _bad(f"point 6b: y header field missing/invalid: {e} (CCI#{ci})")
            if not _same_hdr:
                return _bad(f"point 6b: the signed y header is not the one in this step's witness (CCI#{ci})")
            try:
                _ymsg = y_block_digest({"chain_id": str(_yh_s["chain_id"]),
                                        "height": int(_yh_s["height"]),
                                        "prev": str(_yh_s["prev"]),
                                        "root_y": str(_yh_s["root_y"]),
                                        "ts": int(_yh_s["ts"])})
                _sig_ok = _ecdsa_verify(bytes.fromhex(str(y_pubkey)), _ymsg,
                                        bytes.fromhex(_sig_hex))
            except Exception as e:
                return _bad(f"point 6b: y block signature verification raised: {e} (CCI#{ci})")
            if not _sig_ok:
                return _bad(f"point 6b: invalid y header signature (CCI#{ci}: {_sig_hex[:16]}...)")
        y_hdr = blake3_hash([_fqv(w["y_c"]), _fqv(w["y_h"]),
                               _fqv(w["y_p"]), _fqv(w["y_r"]),
                               _fqv(w["y_t"])])
        yh = int(_fqv(w["y_h"]))
        _yh_hex = fq_to_hex(y_hdr)
        if ytree_self is not None:
            _prev_yh = ytree_self.get(yh)
            if _prev_yh is None:
                return _bad(f"point 6c: y height {yh} is not in the confirmed y prefix"
                            f" (x must backfill the contiguous y header range starting at h"
                            f"{min(ytree_self) if ytree_self else 0} via y_chain_new)")
            if str(_prev_yh).lower() != _yh_hex.lower():
                return _bad(f"point 6c: two different headers at y height {yh}"
                            f" (recorded {str(_prev_yh)[:16]}... != this step {_yh_hex[:16]}...;"
                            f"y looks rolled back or forked: both headers have valid but contradictory signatures)")
        _new_yheads.append([yh, _yh_hex])
        if yh >= height_y_run:
            height_y_run, hash_y_run = yh, y_hdr

    for _tx in txs:
        _w = _aspv.get(getattr(_tx, "txid", None).hex()
                       if getattr(_tx, "txid", None) else None) or {}
        if not _w.get("ybit_sib"):
            continue
        _h = int(_w["y_h"])
        _hdr = blake3_hash([int(int(_w["y_c"])), int(int(_w["y_h"])),
                            int(int(_w["y_p"])), int(int(_w["y_r"])),
                            int(int(_w["y_t"]))])
        if _h >= height_y_run:
            height_y_run, hash_y_run = _h, _hdr

    def _xin_map(items):
        out = {}
        for it in (items or ()):
            if isinstance(it, (list, tuple)) and len(it) == 2:
                out[_khex(it[0])] = str(it[1])
            else:
                out[_khex(it)] = ""
        return out

    if _vs:
        balance_in = _led.balance
        leaves = None
        slot_ctr = 0
    else:
        xout = {_khex(k) for k in state.get("xout_seen", ())}
        xin = _xin_map(state.get("xin_seen"))
        _utxos = state.get("utxos", {})
        uamt = {k: int(v["amount"]) for k, v in _utxos.items()}
        leaves = {}
        for k, u in _utxos.items():
            if u["chain_id"] == chain_id and u["dst"] == chain_id:
                leaves[int(u["slot"])] = SXA.utxo_key_of(
                    elem_of(bytes.fromhex(u["txid"])), int(u["index"]),
                    int(u["amount"]))
        slot_ctr = int(state.get("next_idx_in", 0))
        balance_in = int(state.get("balance_in", 0))

    cci_total = cco_total = mint_total = burn_total = 0
    for tx in txs:
        xin_now = []
        for i in tx.inputs:
            if i.src_chain != chain_id:
                k = _khex(xin_key(i.ref_txid, chain_id))
                if _vs:
                    if _led.has_xin(k):
                        return _bad(f"point 3: duplicate cross-chain input address (cumulative set): {k[:16]}..."
                                    f"({i.src_chain}/{i.ref_txid.hex()[:12]}"
                                    f":{i.index} is already consumed)")
                    _led.add_xin(k, str(i.src_chain))
                else:
                    if k in xin:
                        return _bad(f"point 3: duplicate cross-chain input address (cumulative set): {k[:16]}..."
                                    f"({i.src_chain}/{i.ref_txid.hex()[:12]}"
                                    f":{i.index} is already consumed)")
                    xin[k] = str(i.src_chain)
                _d_xin.append([k, str(i.src_chain)])
                if _vs:
                    _amt = _claim_amt.get((i.src_chain, i.ref_txid.hex(),
                                           int(i.index)))
                    if _amt is None:
                        return _bad(f"point 7: the CCI is missing the verified source tx witness: "
                                    f"{i.src_chain}/{i.ref_txid.hex()[:12]}"
                                    f":{i.index}")
                else:
                    _amt = uamt[_ukey(i.src_chain, i.ref_txid, int(i.index))]
                cci_total += _amt
                xin_now.append(_amt)
        spent_now = []
        for i in tx.inputs:
            if i.src_chain != chain_id:
                continue
            uk = _ukey(i.src_chain, i.ref_txid, int(i.index))
            if _vs:
                _rec = _led.pop_utxo(uk)
                if _rec is None:
                    return _bad(f"point 4: UTXO does not exist or is already spent: {i.src_chain}/"
                                f"{i.ref_txid.hex()[:12]}:{i.index} (double spend)")
                _d_udel.append(uk)
                _amt = int(_rec["amount"])
                if not 0 <= _amt < _AMT_MAX:
                    return _bad(f"point 5c: spend amount out of range: {_amt}"
                                " (same bound as the circuit assert_range64(us_amt))")
                spent_now.append(_amt)
                continue
            if uk not in uamt:
                return _bad(f"point 4: UTXO does not exist: {i.src_chain}/"
                            f"{i.ref_txid.hex()[:12]}:{i.index}")
            slot = int(_utxos[uk]["slot"])
            leaf = leaves.pop(slot, None)
            if leaf is None:
                return _bad(f"point 4: double spend: the UTXO leaf no longer exists (slot {slot},"
                            f"{i.src_chain}/{i.ref_txid.hex()[:12]}:{i.index})")
            if leaf != SXA.utxo_key_of(elem_of(i.ref_txid), int(i.index),
                                       uamt[uk]):
                return _bad(f"point 4: the spend leaf does not match the UTXO (slot {slot}: amount/index tampered)")
            if not 0 <= uamt[uk] < _AMT_MAX:
                return _bad(f"point 5c: spend amount out of range (slot {slot}): {uamt[uk]}"
                            " (same bound as the circuit assert_range64(us_amt))")
            spent_now.append(uamt[uk])
        created_now, cco_now = [], 0
        for idx, o in enumerate(tx.outputs):
            if o.dst == chain_id:
                if _vs:
                    _uk = _ukey(chain_id, tx.txid, idx)
                    if _led.has_utxo(_uk):
                        return _bad(f"point 4: duplicate UTXO key: {_uk[:24]}...")
                    _led.put_utxo(_uk, {"chain_id": chain_id,
                                        "txid": tx.txid.hex(), "index": idx,
                                        "amount": int(o.amount),
                                        "addr": recipient_to_json(o.addr),
                                        "dst": chain_id})
                    _d_uadd.append(_uk)
                else:
                    if slot_ctr in leaves:
                        return _bad(f"point 4: sequence slot {slot_ctr} collides with an existing leaf"
                                    " (next_idx out of order)")
                    leaves[slot_ctr] = SXA.utxo_key_of(elem_of(tx.txid), idx,
                                                       int(o.amount))
                    slot_ctr += 1
                created_now.append(int(o.amount))
            else:
                k = _khex(xout_key(tx.txid, o.dst))
                if _vs:
                    if _led.has_xout(k):
                        return _bad(f"point 2: duplicate cross-chain output address (cumulative set): {k[:16]}..."
                                    f"({tx.txid.hex()[:12]}->{o.dst})")
                    _led.add_xout(k)
                else:
                    if k in xout:
                        return _bad(f"point 2: duplicate cross-chain output address (cumulative set): {k[:16]}..."
                                    f"({tx.txid.hex()[:12]}->{o.dst})")
                    xout.add(k)
                _d_xout.append(k)
                cco_now += int(o.amount)
        cco_total += cco_now
        _tx_mint = bool(tx.auth) and not tx.inputs
        _tx_burn = bool(tx.auth) and not tx.outputs
        a_amt = _auth_amt(tx) if (_tx_mint or _tx_burn) else 0
        lhs = (sum(spent_now) + sum(xin_now) + (a_amt if _tx_mint else 0))
        rhs = sum(created_now) + cco_now + (a_amt if _tx_burn else 0)
        if lhs != rhs:
            return _bad(f"point 5: value not conserved: in={lhs} out={rhs}"
                        f" ({tx.txid.hex()[:12]}..., same convention as circuit L533-548)")
        if _tx_mint:
            mint_total += a_amt
        if _tx_burn:
            burn_total += a_amt
    balance = balance_in + cci_total - cco_total + mint_total - burn_total
    if balance < 0:
        return _bad(f"point 5: cumulative balance is negative: {balance}"
                    " (point 10: range64 is unsatisfiable under rust-nova)")
    if balance >= _AMT_MAX:
        return _bad(f"point 5c: cumulative balance >= 2^64: {balance}"
                    " (same bound as the circuit assert_range64(balance_out))")
    if _vs:
        _led.set_balance(balance)
    v = 2 if balance > 0 else 3
    _has_auth = any(getattr(t, "auth", None) for t in txs)
    mark = fq_to_hex(hash_y_run) if (claims or _has_auth) else v
    def _keys_root(entries, what, slot_fn=None):
        from model import slot_of as _slot_of
        if slot_fn is None:
            slot_fn = lambda key, src: _slot_of(key, src, SXA.KDEPTH)
        lv = {}
        for k, src in entries:
            kk = elem_of(bytes.fromhex(k))
            s = slot_fn(kk, src)
            if s in lv and lv[s] != kk:
                return None, (f"point 2/3 {what} key slot collision: slot {s}"
                              f" (source chain {src}; the circuit cannot prove it either)")
            lv[s] = kk
        return SXA.build_tree_sparse(lv, SXA.KDEPTH)["root"], None

    if _vs:
        xout_root = xin_root = utxo_root = int(0)
    else:
        from model import (slot_of as _slot_of, xout_slot as _xout_slot,
                           auth_slot as _auth_slot)
        _lv = {}
        def _put(sl, kk, what):
            if sl in _lv and _lv[sl] != kk:
                return (f"point 2/3 {what} key slot collision: slot {sl}"
                        f" (the circuit cannot prove it either)")
            _lv[sl] = kk
            return None
        for _k in xout:
            _kk = elem_of(bytes.fromhex(_k))
            _err = _put(_xout_slot(_kk, SXA.KDEPTH), _kk, "xout")
            if _err:
                return _bad(_err)
        for _k, _src in sorted(xin.items()):
            _kk = elem_of(bytes.fromhex(_k))
            _err = _put(_slot_of(_kk, _src, SXA.KDEPTH), _kk, "xin")
            if _err:
                return _bad(_err)
        for _k in sorted(_used_auths or ()):
            try:
                _kk = elem_of(bytes.fromhex(_k))
            except (ValueError, TypeError):
                continue
            _err = _put(_auth_slot(int(_kk), SXA.KDEPTH), _kk, "auth")
            if _err:
                return _bad(_err)
        _uniq = SXA.build_tree_sparse(_lv, SXA.KDEPTH)["root"]
        xout_root = xin_root = _uniq
        utxo_root = SXA.build_tree_sparse(leaves, SXA.DEPTH)["root"]

    if _DIAG:
        try:
            import sys as _s
            _root = SXA.build_tree_sparse(leaves, SXA.DEPTH)["root"]
            _s.stderr.write(
                f"[DIAG tee] chain={chain_id} DEPTH={SXA.DEPTH} "
                f"sxafile={getattr(SXA, '__file__', '?')} "
                f"next_idx_in={state.get('next_idx_in')} "
                f"utxos_n={len(state.get('utxos') or {})} "
                f"leaves_post={ {int(k): hex(int(v)) for k, v in leaves.items()} } "
                f"recomputed_root={_root}\n")
            _s.stderr.flush()
        except Exception:
            pass

    _yself_root = None
    if ytree_self is not None:
        _yv = {int(k): str(v) for k, v in ytree_self.items()}
        for _k, _v in _new_yheads:
            _yv[int(_k)] = str(_v)
        if _yv:
            _lv = {k: fq_bytes(bytes.fromhex(v)) for k, v in _yv.items()}
            _yself_root = fq_to_hex(
                SXA.build_tree_sparse(_lv, SXA.TREE_Y_DEPTH)["root"])

    derived = {
        "xout_root": fq_to_hex(xout_root),
        "xin_root": fq_to_hex(xin_root),
        "utxo_root": fq_to_hex(utxo_root),
        "txroot": txroot,
        "tree_y_self": _yself_root,
        "balance": fq_to_hex(blake3_hash([int(balance), int(state.get("bal_salt", 0))])),
        "balance_plain": int(balance),
        "mint_total": int(mint_total),
        "burn_total": int(burn_total),
        "cci_total": int(cci_total),
        "cco_total": int(cco_total),
        "v": v,
        "hash_y": fq_to_hex(hash_y_run),
        "height_y": fq_to_hex(int(height_y_run)),
        "tree_y": fq_to_hex(tree_y_fq),
        "mark": mark,
        "has_cci": bool(claims),
        "next_idx_final": slot_ctr,
        "yheads_new": _new_yheads,
        "block_hash": _bh,
        "vstate_out": (_led.to_dict() if (_vs and _led.supports_full_state)
                       else (None if _vs else {})),
        "state_root": (_led.state_root()
                       if (_vs and not _led.supports_full_state) else ""),
        "vstate_delta": ({"uadd": {k: _led.get_utxo(k) for k in _d_uadd
                                   if _led.has_utxo(k)},
                          "udel": [k for k in _d_udel
                                   if not _led.has_utxo(k)],
                          "xout_add": _d_xout,
                          "xin_add": _d_xin,
                          "auth_add": _d_auth,
                          "balance": balance}
                         if _vs else {}),
    }
    return (True, "", derived)


def cross_check_pub_ins(derived: dict, pub_ins: dict):
    if not isinstance(pub_ins, dict):
        return (False, "the proof is missing public inputs")
    for name in ("xout_root", "xin_root", "utxo_root", "txroot", "balance",
                 "v", "hash_y", "height_y"):
        want = derived[name]
        want_hex = want if isinstance(want, str) else fq_to_hex(int(want))
        got = pub_ins.get(name)
        if got is None:
            return (False, f"the proof is missing public input {name}")
        if str(got).lower() != want_hex.lower():
            _extra = (f" | pub_ins.utxo_root={pub_ins.get('utxo_root')}"
                      if (_DIAG and name == "utxo_root") else "")
            return (False, f"{name} does not match the proof public input: TEE recomputed "
                           f"{want_hex[:16]}... != pub_ins {str(got)[:16]}…" + _extra)
    return (True, "")
