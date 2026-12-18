import json
import os
import shutil
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_CHAIN = os.path.dirname(_HERE)
sys.path.insert(0, _CHAIN)

os.environ["DEMO_SIM_KEYFILE"] = os.path.join(tempfile.mkdtemp(prefix="poc_sim_"), "sim_key.json")

os.environ.setdefault("POC_ALLOW_NOPROOF", "1")
os.environ.setdefault("POC_ALLOW_SIM", "1")
os.environ["DEMO_ZKP_BACKEND"] = "python-noproof"
os.environ.setdefault("DEMO_TEE_BACKEND", "sim")

_DATA = os.path.join(tempfile.gettempdir(), "demo_test", "spv_yhdr")
shutil.rmtree(_DATA, ignore_errors=True)
os.makedirs(_DATA, exist_ok=True)
_iso = json.load(open(os.path.join(_CHAIN, "..", "config.y.json"), encoding="utf-8"))
_iso["node"]["data_root"] = os.path.join(_DATA, "y")
_iso["storage"]["root"] = _DATA
_ky = os.path.join(_DATA, "y")
os.makedirs(_ky, exist_ok=True)
_iso_cfg = os.path.join(_DATA, "config.y.json")
with open(_iso_cfg, "w", encoding="utf-8") as _f:
    json.dump(_iso, _f, ensure_ascii=False, indent=2)
os.environ["DEMO_CONFIG"] = _iso_cfg

import chain as CH
import model as M
import y_node as YN
import storage as _ST

YN.STORE = _ST.Storage(os.path.join(_DATA, "y"))
for _m in (YN.Y_BLOCKS, YN.PENDING, YN.SRC, YN.TREE_Y_LEAVES, YN.TREE_Y_ROOTS):
    _m.clear()
YN.TREE_Y_ROOT = None

_P = _F = 0


def ck(tag, cond, extra=""):
    global _P, _F
    if cond:
        _P += 1
        print("  [OK] " + tag)
    else:
        _F += 1
        print("  [XX] " + tag + (("   " + str(extra)) if extra else ""))


def _hdr(**kw):
    core = {"chain_id": "y", "height": 7, "prev": "11" * 32,
            "root_y": "22" * 32, "ts": 1700000000}
    core.update(kw)
    core["hash"] = M.y_block_header_hash_hex(core)
    return core


print("== 1) y block header self-consistency ==")
_good = _hdr()
ck("a correct header passes", CH._y_header_verified(_good)["hash"] == _good["hash"])
for fld, val in (("prev", "33" * 32), ("root_y", "44" * 32),
                 ("height", 8), ("ts", 1700000001), ("chain_id", "x1")):
    _bad = dict(_good, **{fld: val})
    try:
        CH._y_header_verified(_bad)
        ck(f"tampering with {fld} must be rejected", False)
    except CH.ChainError as e:
        ck(f"tampering with {fld} must be rejected({getattr(e, 'code', '')})",
           getattr(e, "code", "") == "SPV_BAD_YHEADER")
try:
    CH._y_header_verified({k: v for k, v in _good.items() if k != "prev"})
    ck("a missing field must be rejected", False)
except CH.ChainError as e:
    ck("a missing field must be rejected", getattr(e, "code", "") == "SPV_BAD_YHEADER")
try:
    _nh = {k: v for k, v in _good.items() if k != "hash"}
    CH._y_header_verified(_nh)
    ck("a missing hash must be rejected", False)
except CH.ChainError as e:
    ck("a missing hash must be rejected", getattr(e, "code", "") == "SPV_BAD_YHEADER")

print("== 2) what tree_y=null means ==")
for val in (None, "", 0):
    try:
        CH._tree_y_of({"tree_y_root": val}, "t")
        ck(f"tree_y={val!r} must raise a retryable error", False)
    except CH.ChainError as e:
        ck(f"tree_y={val!r} ⇒ {e.code}/{e.http_status}/retryable={e.retryable}",
           e.code == "WAIT_Y_BLOCK" and e.http_status == 503 and e.retryable)
_rt = M.fq_to_hex(M.slot_hex("ab" * 32))
ck("a normal root is returned as is", CH._tree_y_of({"tree_y_root": _rt}, "t") == _rt)

print("== 3) an empty y ledger yields no fake root ==")
YN.Y_BLOCKS.clear()
YN.PENDING.clear()
YN.SRC.clear()
YN.TREE_Y_LEAVES.clear()
YN.TREE_Y_ROOTS.clear()
YN.TREE_Y_ROOT = None
ck("empty ledger: tree_y_root_for_query() is None", YN.tree_y_root_for_query() is None)
_empty_root = M.fq_to_hex(
    __import__("zkcore.step_xaddr", fromlist=["x"]).build_tree_sparse(
        {}, __import__("zkcore.step_xaddr", fromlist=["x"]).TREE_Y_DEPTH)["root"])
ck("(control) the empty tree root is itself a non-zero constant -- exactly the fake anchor to avoid",
   _empty_root != "0" * 64 and YN.tree_y_root_for_query() != _empty_root,
   _empty_root[:16])
ck("looking up a missing header => exists False (no root handed out)",
   YN._inclusion_impl({"chain_id": "x1", "height": 0}).get("exists") is False)

print("== 4) a tampered on-disk s.y_header => refuses to load ==")
_yh = _hdr()
_orig = CH._y_header_verified
_saved = dict(_yh)
try:
    CH._y_header_verified(dict(_saved, prev="99" * 32))
    ck("(precondition) the tampered copy really fails the check", False)
except CH.ChainError:
    ck("(precondition) the tampered copy really fails the check", True)

print("== 5) a 5-tuple witness != y_header.hash => rejected ==")
import zkcore.step_xaddr as SXA
from model import blake3_hash as _ah, elem_of as _eo
from zkcore.merkle import root_from_path as _rfp

_ref = "ab" * 32
_txsib = [0]
_txroot = _rfp(_eo(bytes.fromhex(_ref)), _txsib, [0])
_hdr = {"chain_id": "x2", "height": 0, "prev": "00" * 32, "ts": 1,
        "txroot": M.fq_to_hex(_txroot), "mark": 2, "hash": "00" * 32}
_w = {"c": M.chain_elem("x2"), "h": 0, "p": 0, "t": _txroot, "k": M.mark_to_fq(2),
      "h_sib": [0] * SXA.YDEPTH, "h_bit": [0] * SXA.YDEPTH,
      "tx_sib": _txsib, "tx_bit": [0],
      "y_c": M.chain_elem("y"), "y_h": 7, "y_p": 0, "y_r": 0, "y_t": 1,
      "ybit_sib": [0] * SXA.TREE_Y_DEPTH, "ybit_bit": [0] * SXA.TREE_Y_DEPTH,
      "src_elems": [0]}
_leaf2 = _ah([_w["c"], _w["h"], _w["p"], _w["t"], _w["k"]])
_l2 = _rfp(_leaf2, _w["h_sib"], _w["h_bit"])
_yh2 = {"chain_id": "y", "height": 7, "prev": "00" * 32,
        "root_y": M.fq_to_hex(_l2), "ts": 1,
        "hash": "ff" * 32}
_q = {"included_root": M.fq_to_hex(_l2), "y_height": 7, "index": 0,
      "siblings": [], "tree_y_root": M.fq_to_hex(_l2)}


class _Stub:
    chain_id = "x1"
    log = staticmethod(lambda *a, **k: None)
    _verify_cci_witness = CH.XChain._verify_cci_witness


try:
    _Stub()._verify_cci_witness("x2", _ref, 0, 0, _hdr, _q, dict(_yh2), _w,
                                {"src_tx": {}})
    ck("a 5-tuple that disagrees with y_header.hash must be rejected", False)
except CH.ChainError as e:
    ck("a 5-tuple that disagrees with y_header.hash => the new check fires",
       getattr(e, "code", "") == "CCI_SPV" and "y_header.hash" in str(e), str(e)[:100])

print("== 6) the auth-SPV record shape: element form and full header coexist ==")
_q2 = {"index": 0, "y_height": 7,
       "siblings": ["00" * 32] * SXA.YDEPTH,
       "tree_y_siblings": ["00" * 32] * SXA.TREE_Y_DEPTH,
       "tree_y_root": "ab" * 32, "y_header": _good, "y_tee": {"sig": "00"}}
_spv = CH._auth_spv_from_y(_q2)
ck("the auth SPV carries the full y header (with hash)",
   isinstance(_spv.get("y_header"), dict)
   and _spv["y_header"].get("hash") == _good["hash"])
ck("the header hash can be recomputed independently",
   M.y_block_header_hash_hex({k: _spv["y_header"][k]
                              for k in ("chain_id", "height", "prev", "root_y", "ts")})
   == _spv["y_header"]["hash"])
ck("the 5-tuple element form is still there (the circuit witness needs it)",
   all(k in _spv for k in ("y_c", "y_h", "y_p", "y_r", "y_t")))
ck("tree_y_root is an element (not a hex string)",
   isinstance(_spv.get("tree_y_root"), int) and _spv["tree_y_root"] != 0)
try:
    CH._auth_spv_from_y(dict(_q2, y_header=dict(_good, prev="77" * 32)))
    ck("a bad header inside the auth SPV must be rejected", False)
except CH.ChainError as e:
    ck("a bad header inside the auth SPV must be rejected(SPV_BAD_YHEADER)",
       getattr(e, "code", "") == "SPV_BAD_YHEADER")

print("== 7) fetching the tree_y level by y header hash (only a self-computed hash can be the key) ==")
_y0 = {"chain_id": "y", "height": 0, "prev": "00" * 32,
       "root_y": "cc" * 32, "ts": 1794000000}
_y0["hash"] = M.y_block_header_hash_hex(_y0)
_y0.update({"entries": [], "auths": [], "included_root": _y0["root_y"],
            "n_included": 0})
YN.Y_BLOCKS.append(_y0)
YN._tree_y_append(0, _y0["hash"])
_r = YN.tree_y_path_by_hash(_y0["hash"])
ck("a known header => a path exists", isinstance(_r, dict) and _r.get("exists") is True)
ck("the path depth = TREE_Y_DEPTH",
   len(_r.get("tree_y_siblings") or []) == SXA.TREE_Y_DEPTH)
ck("the y header comes back with a self-consistent hash",
   _r["y_header"]["hash"] == _y0["hash"]
   == M.y_block_header_hash_hex({k: _r["y_header"][k]
                                 for k in ("chain_id", "height", "prev", "root_y", "ts")}))
ck("the slot = the y height", _r["y_height"] == 0)
_leaf = M.y_block_header_hash_hex(_y0)
_root = _rfp(M.slot_hex(_leaf), [M.slot_hex(x) for x in _r["tree_y_siblings"]],
             [0] * SXA.TREE_Y_DEPTH)
ck("replaying the path == tree_y_root", M.fq_to_hex(_root) == _r["tree_y_root"])
ck("an unknown header => None (no invented root)",
   YN.tree_y_path_by_hash("ee" * 32) is None)

print("\nresult: %d passed / %d failed" % (_P, _F))
sys.exit(1 if _F else 0)
