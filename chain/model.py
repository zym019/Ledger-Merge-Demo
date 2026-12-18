
import hashlib as _hashlib
import json
import os
import re
import threading
import time
import traceback
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer


from zkcore.hashing import blake3_compress, blake3_hash, HASH_BYTES
_HEX_RE = re.compile(r"^[0-9a-fA-F]{" + str(HASH_BYTES * 2) + r"}$")
from secp256k1 import sign, verify
HASH_HEX_LEN = HASH_BYTES * 2
ZERO_HEX = "00" * HASH_BYTES

POST_LOCK = threading.Lock()
MAX_BODY_BYTES = 8 * 1024 * 1024


class BodyTooLarge(Exception):
    pass


def asset(name: str) -> str:
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    with open(p, encoding="utf-8") as f:
        return f.read()




def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


U256 = 1 << (HASH_BYTES * 8)


def u256(x) -> int:
    n = int(x)
    return n if 0 <= n < U256 else n % U256




def elem_of_bytes(b) -> int:
    b = bytes(b)
    if len(b) > HASH_BYTES:
        b = b[-HASH_BYTES:]
    return int.from_bytes(b, "little")


def bytes_of_elem(x) -> bytes:
    return u256(x).to_bytes(HASH_BYTES, "little")


def elem_of(x) -> int:
    if isinstance(x, int):
        return x
    if isinstance(x, (bytes, bytearray)):
        return elem_of_bytes(x)
    return slot_hex(str(x))


def slot_hex(h) -> int:
    t = str(h or "").strip()
    if t[:2].lower() == "0x":
        t = t[2:]
    if not t:
        return 0
    b = bytes.fromhex(t)
    if len(b) > HASH_BYTES:
        raise ValueError(f"hex field exceeds {HASH_BYTES} bytes: {len(b)}")
    return elem_of_bytes(b.ljust(HASH_BYTES, b"\x00"))


def chain_elem(chain_id) -> int:
    b = str(chain_id or "").encode("utf-8")
    if len(b) > CHAIN_ID_MAX:
        raise ValueError("chain_id exceeds %d bytes (the circuit only uses word0): %d bytes %r"
                         % (CHAIN_ID_MAX, len(b), chain_id))
    return elem_of_bytes(b.ljust(HASH_BYTES, b"\x00"))


def u64_elem(v) -> int:
    return int(v)


CHAIN_ID_MAX = 8


def fq_bytes(b) -> int:
    if isinstance(b, int):
        return u256(b)
    return elem_of_bytes(b)


def fq_hex(h: str) -> int:
    return slot_hex(h)


def fq_str(s: str) -> int:
    b = str(s).encode("utf-8")
    if len(b) > HASH_BYTES:
        raise ValueError("string exceeds %d bytes: %d" % (HASH_BYTES, len(b)))
    return elem_of_bytes(b.ljust(HASH_BYTES, b"\x00"))


def fq_to_bytes(x) -> bytes:
    return bytes_of_elem(x)


def fq_to_hex(x: int) -> str:
    return bytes_of_elem(x).hex()


def blake3_bytes(data: bytes) -> int:
    b = bytes(data)
    if not b:
        return blake3_hash([int(0)])
    chunks = [elem_of_bytes(b[k:k + HASH_BYTES].ljust(HASH_BYTES, b"\x00"))
              for k in range(0, len(b), HASH_BYTES)]
    return blake3_hash([len(b)] + chunks)


def blake3_bytes_hex(data: bytes) -> str:
    return fq_to_hex(blake3_bytes(data))


PUBKEY_BYTES = 65
USERID_MAX_BYTES = 1 << 20

OFFLINE_SEP = "~"
_OFFLINE_ADDR_RE = re.compile(r"^([^~]+)~(\d{8})~(\d{1,4})$")


def offline_addr_shape(s):
    m = _OFFLINE_ADDR_RE.match(str(s or ""))
    if not m:
        return None
    main = m.group(1)
    if not main or main[0].isdigit():
        return None
    return main, m.group(2), int(m.group(3))


def addr_is_pubkey_str(s) -> bool:
    t = str(s if s is not None else "").strip()
    if t[:2].lower() == "0x":
        t = t[2:]
    return bool(t) and t[0].isdigit()


def validate_user_id(s) -> bytes:
    s = str(s if s is not None else "")
    if not s:
        raise ValueError("userId must not be empty")
    if s[0].isdigit():
        raise ValueError("userId must not start with a digit (digits are reserved for pubkey hex)")
    if OFFLINE_SEP in s:
        raise ValueError(
            f"userId must not contain {OFFLINE_SEP!r}: it is the offline address separator"
            f" (valid form: {s.split(OFFLINE_SEP)[0] or 'userId'}~YYYYMMDD~N)")
    b = s.encode("utf-8")
    if len(b) > USERID_MAX_BYTES:
        raise ValueError(f"userId is abnormally long: {len(b)} bytes")
    return b


def recipient_to_json(pubkey: bytes) -> str:
    b = bytes(pubkey)
    if b[:1] == b"\x04" and len(b) == PUBKEY_BYTES:
        return b.hex()
    return b.decode("utf-8")


def recipient_from_json(s) -> bytes:
    if isinstance(s, (bytes, bytearray)):
        return bytes(s)
    s = str(s)
    if addr_is_pubkey_str(s):
        try:
            b = bytes.fromhex(s)
            if len(b) == PUBKEY_BYTES and b[0] == 0x04:
                return b
        except ValueError:
            pass
        raise ValueError(f"an address starting with a digit must be 65B pubkey hex (04...): {s[:20]!r}")
    if OFFLINE_SEP in s:
        if offline_addr_shape(s) is None:
            raise ValueError(
                "userId must not contain %r: it is the offline address separator (valid form, e.g. bob~20270204~90)"
                % OFFLINE_SEP)
        b = s.encode("utf-8")
        if len(b) > USERID_MAX_BYTES:
            raise ValueError(f"offline address is abnormally long: {len(b)} bytes")
        return b
    return validate_user_id(s)


def idx_bits(idx: int, depth: int) -> list:
    idx = int(idx)
    return [(idx >> d) & 1 for d in range(int(depth))]


def addr_elem(pub) -> int:
    if isinstance(pub, int):
        pub = fq_to_bytes(pub)
    elif isinstance(pub, str):
        t = pub.strip()
        if t[:2].lower() == "0x":
            t = t[2:]
        pub = recipient_from_json(t)
    return blake3_bytes(pub)


def dst_elem(dst) -> int:
    return chain_elem(str(dst))


_CHAIN_NUM: dict = {}


def set_chain_numbers(mapping: dict):
    _CHAIN_NUM.update({k: int(v) for k, v in mapping.items()})


def chain_num(chain_id: str) -> int:
    n = _CHAIN_NUM.get(chain_id)
    if n is not None:
        return n
    if chain_id.startswith("x") and chain_id[1:].isdigit():
        return int(chain_id[1:])
    if chain_id == "y":
        return 4
    raise KeyError(f"chain id {chain_id!r} has no numeric chain number configured (node.num / peers in the config)")


def xout_key(txid: bytes, dst: str) -> bytes:
    return fq_to_bytes(blake3_hash([fq_bytes(txid), dst_elem(dst)]))


def xin_key(ref_txid: bytes, dst_chain: str) -> bytes:
    return xout_key(ref_txid, dst_chain)


def legacy_merkle_root(leaves: list) -> bytes:
    if not leaves:
        return b"\x00" * HASH_BYTES
    level = [fq_bytes(bytes.fromhex(l)) if isinstance(l, str) else fq_bytes(l)
             for l in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            a = level[i]
            b = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(blake3_compress(a, b))
        level = nxt
    return fq_to_bytes(level[0])


def legacy_merkle_path(leaves: list, index: int):
    path, sides = [], []
    level = [fq_bytes(bytes.fromhex(l)) if isinstance(l, str) else fq_bytes(l)
             for l in leaves]
    idx = index
    while len(level) > 1:
        sib = idx ^ 1
        if sib >= len(level):
            sib = idx
        path.append(fq_to_hex(level[sib]))
        sides.append(0 if sib == idx else (idx & 1))
        nxt = []
        for i in range(0, len(level), 2):
            a = level[i]
            b = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(blake3_compress(a, b))
        level = nxt
        idx //= 2
    return path, sides


def verify_merkle_path(leaf_hex: str, path: list, sides: list, root_hex: str) -> bool:
    cur = fq_hex(leaf_hex)
    for sib, side in zip(path, sides):
        s = fq_hex(sib)
        cur = blake3_compress(s, cur) if side else blake3_compress(cur, s)
    return fq_to_hex(cur) == root_hex



def tx_tree_root_sparse(txids) -> str:
    from zkcore import step_xaddr as SXA
    return fq_to_bytes(SXA.tx_tree_root(_txid_bytes(txids))).hex()


def tx_path_sparse(txids, index: int):
    from zkcore import step_xaddr as SXA
    sibs, bits = SXA.tx_path_for(_txid_bytes(txids), index)
    return [fq_to_hex(s) for s in sibs], [int(b) for b in bits]


def _txid_bytes(txids):
    return [bytes.fromhex(t) if isinstance(t, str) else t for t in txids]


def y_included_leaf(header: dict) -> bytes:
    return fq_to_bytes(blake3_hash([
        chain_elem(header["chain_id"]), u64_elem(header["height"]),
        fq_hex(header["prev"]),
        fq_hex(header["txroot"]),
        mark_to_fq(header["mark"]),
    ]))


def mark_to_fq(mark) -> int:
    if isinstance(mark, str) and len(mark) == HASH_BYTES * 2 and _HEX_RE.match(mark):
        return fq_hex(mark)
    try:
        return int(int(mark))
    except (TypeError, ValueError):
        return fq_hex(str(mark))


TS_MAX_SKEW = 3600


def mark_digest(chain_id, height, prev, txroot, ts, mark) -> bytes:
    return fq_to_bytes(blake3_hash([
        chain_elem(chain_id), u64_elem(height),
        fq_hex(prev),
        fq_hex(txroot),
        u64_elem(ts),
        mark_to_fq(mark),
    ]))


def auth_acc_of(auths) -> int:
    acc = int(0)
    for a in (auths or ()):
        h = auth_hash_of(a)
        if int(h) == 0:
            continue
        acc = blake3_hash([acc, h])
    return acc


Y_BLOCK_DOMAIN = "demo/y-block/v1"


def y_block_digest(core: dict, domain: str = None) -> bytes:
    return fq_to_bytes(blake3_hash([
        fq_str(domain or Y_BLOCK_DOMAIN), chain_elem(core["chain_id"]),
        u64_elem(core["height"]), fq_hex(core["prev"]), fq_hex(core["root_y"]),
        u64_elem(core["ts"]),
    ]))


def header_elems(core: dict) -> list:
    return [chain_elem(core["chain_id"]), u64_elem(core["height"]),
            fq_hex(core["prev"]), fq_hex(core["txroot"]),
            u64_elem(core["ts"])]


def block_header_hash(core: dict) -> bytes:
    return fq_to_bytes(blake3_hash(header_elems(core)))


def block_header_hash_hex(core: dict) -> str:
    return block_header_hash(core).hex()


def y_block_header_hash_hex(core: dict) -> str:
    return fq_to_hex(blake3_hash([
        chain_elem(core["chain_id"]), u64_elem(core["height"]), fq_hex(core["prev"]),
        fq_hex(core["root_y"]), u64_elem(core["ts"])]))


TXID_IN_SLOTS = 2
TXID_OUT_SLOTS = 2
TXID_XOUT_SLOTS = 1

def _validated_chains(_out, _who: str):
    _out = tuple(str(x) for x in _out)
    if len(_out) > 255:
        raise ValueError(
            f"{_who} allows at most 255 entries (8-bit tag: 2^8=256, one slot kept free); "
            f"got {len(_out)}")
    if len(set(_out)) != len(_out):
        raise ValueError(f"{_who} has duplicate entries")
    return _out


def _src_chains_from_cfg():
    _env = (os.environ.get("ZK_SRC_CHAINS") or "").strip()
    if _env:
        if _env.isdigit():
            _n = int(_env)
            if _n < 1:
                raise ValueError("ZK_SRC_CHAINS must have at least 1 entry")
            return _validated_chains((f"x{i}" for i in range(1, _n + 1)),
                                     "ZK_SRC_CHAINS")
        return _validated_chains(
            (x.strip() for x in _env.split(",") if x.strip()), "ZK_SRC_CHAINS")

    _p = os.environ.get("DEMO_CONFIG")
    if not _p or not os.path.isfile(_p):
        return None
    try:
        with open(_p, encoding="utf-8") as _f:
            _cfg = json.load(_f)
    except Exception:
        return None
    _params = dict(_cfg.get("params") or {})
    _prof = (os.environ.get("DEMO_PROFILE") or "").strip()
    if _prof:
        _params.update(((_cfg.get("profiles") or {}).get(_prof) or {}).get("params") or {})
    _v = _params.get("src_chains")
    if not _v:
        return None
    return _validated_chains(_v, "params.src_chains")


SRC_CHAINS = _src_chains_from_cfg() or tuple(f"x{i}" for i in range(1, 255))


def src_tag_bits() -> int:
    n = max(1, len(SRC_CHAINS))
    k = 1
    while (1 << k) < n + 2:
        k += 1
    return k


XOUT_TAG = len(SRC_CHAINS)
AUTH_TAG = len(SRC_CHAINS) + 1


def auth_slot(auth_hash, depth: int) -> int:
    k = src_tag_bits()
    inner = depth - k
    v = int(auth_hash) if not isinstance(auth_hash, (bytes, bytearray)) \
        else elem_of_bytes(auth_hash)
    return (AUTH_TAG << inner) | (v % (1 << inner))


def xout_slot(key, depth: int) -> int:
    k = src_tag_bits()
    inner = depth - k
    v = int(key) if not isinstance(key, (bytes, bytearray))         else elem_of_bytes(key)
    return (XOUT_TAG << inner) | (v % (1 << inner))


def slot_of(key, src: str, depth: int) -> int:
    k = src_tag_bits()
    inner = depth - k
    tag = src_tag(src)
    v = int(key) if not isinstance(key, (bytes, bytearray)) else elem_of_bytes(key)
    return (tag << inner) | (v % (1 << inner))


def src_tag(src) -> int:
    if isinstance(src, str):
        if src in SRC_CHAINS:
            return SRC_CHAINS.index(src)
        raise ValueError(f"source chain {src!r} is not in the whitelist {SRC_CHAINS}"
                         f" (adding a chain requires a circuit change and a vk regeneration)")
    v = int(src)
    for i, name in enumerate(SRC_CHAINS):
        if chain_elem(name) == v:
            return i
    raise ValueError(f"source chain id {hex(v)} is not in the whitelist {SRC_CHAINS}"
                     f" (adding a chain requires a circuit change and a vk regeneration)")


AUTH_ELM_ORDER = ("op", "chain_id", "amount", "expiry", "nonce")
AUTH_ELM_COUNT = len(AUTH_ELM_ORDER)


pubkey_elem = addr_elem


def _raw_elem(x):
    if isinstance(x, int):
        return u256(x)
    if isinstance(x, bytes):
        return elem_of_bytes(x)
    t = str(x).strip()
    if t[:2].lower() == "0x":
        t = t[2:]
    if t and len(t) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in t):
        return slot_hex(t)
    return fq_str(t)


def auth_elems(auth) -> list:
    if not auth or auth.get("payload") is None:
        return []
    p = auth["payload"]
    op = str(p.get("op", "")).lower()
    op_code = int(2 if op in ("burn", "redeem") else (1 if op == "mint" else 0))
    return [op_code,
            chain_elem(str(p.get("chain_id", ""))),
            int(int(p.get("amount", 0))),
            int(int(p.get("expiry_height", 0))),
            _raw_elem(p.get("nonce", ""))]


def auth_hash_of(auth) -> int:
    e = auth_elems(auth)
    if not e:
        return int(0)
    return blake3_hash(e)


def txid_elems(chain_id: str, inputs: list, outputs: list, auth=None,
                ts: int = 0) -> list:
    loc_out = [o for o in outputs if o.dst == chain_id]
    x_out = [o for o in outputs if o.dst != chain_id]
    if (len(inputs) > TXID_IN_SLOTS or len(loc_out) > TXID_OUT_SLOTS
            or len(x_out) > TXID_XOUT_SLOTS):
        raise ValueError(
            f"tx shape out of bounds: in={len(inputs)}/local out={len(loc_out)}/"
            f"cross out={len(x_out)} (slots {TXID_IN_SLOTS}/{TXID_OUT_SLOTS}/"
            f"{TXID_XOUT_SLOTS}; split the tx or raise the circuit K)")
    elems = [chain_elem(chain_id), int(len(inputs)), int(len(outputs))]
    for j in range(TXID_IN_SLOTS):
        if j < len(inputs):
            i = inputs[j]
            elems += [fq_bytes(i.ref_txid), int(i.index),
                      chain_elem(i.src_chain)]
        else:
            elems += [int(0), int(0), int(0)]
    for j in range(TXID_OUT_SLOTS):
        if j < len(loc_out):
            o = loc_out[j]
            elems += [int(o.amount), addr_elem(o.addr), dst_elem(o.dst)]
        else:
            elems += [int(0), int(0), int(0)]
    if x_out:
        o = x_out[0]
        elems += [int(o.amount), addr_elem(o.addr), dst_elem(o.dst)]
    else:
        elems += [int(0), int(0), int(0)]
    elems.append(u64_elem(ts))
    elems.append(auth_hash_of(auth))
    return elems


def txid_elems_of_tx_dict(tx: dict) -> list:
    chain_id = tx.get("chain_id", "")
    ins = tx.get("in") or []
    outs = tx.get("out") or []
    loc_out = [o for o in outs if o.get("dst") == chain_id]
    x_out = [o for o in outs if o.get("dst") != chain_id]

    class _I:
        __slots__ = ("ref_txid", "index", "src_chain")

        def __init__(self, r, i, s):
            self.ref_txid, self.index, self.src_chain = r, i, s

    class _O:
        __slots__ = ("amount", "addr", "dst")

        def __init__(self, a, p, d):
            self.amount, self.addr, self.dst = a, p, d

    def _b(h):
        if isinstance(h, str):
            return bytes.fromhex(h)
        if isinstance(h, int):
            return fq_to_bytes(h)
        return h

    def _recipient(v):
        return fq_to_bytes(v) if isinstance(v, int) else recipient_from_json(v)

    _ins = [_I(_b(i.get("ref", "")), int(i.get("index", 0)),
               str(i.get("src", ""))) for i in ins]
    _outs = [_O(int(o.get("amount", 0)),
                _recipient(o.get("addr", o.get("pubkey", ""))),
                str(o.get("dst", ""))) for o in outs]
    return txid_elems(chain_id, _ins, _outs, tx.get("auth"),
                      int(tx.get("ts") or 0))


def permit_payload(tx) -> bytes:
    _tid = getattr(tx, "txid", None)
    if not _tid:
        raise ValueError("permit_payload: the tx has no txid yet (cannot bind the whole tx)")
    _lab = getattr(tx, "remark", "") or ""
    return (bytes(_tid)
            + _hashlib.sha256(str(_lab).encode("utf-8")).digest())


DECLARE_DOMAIN = b"xchain-declare-v1|"

QUOTE_DOMAIN = b"xchain-quote-v1|"
DECLARE_DOMAIN_V2 = b"xchain-declare-v2|"

DECL_FLAG_OFFLINE = 0x01

DECL_BTS_BITS = 48
DECL_BTS_MAX = 1 << DECL_BTS_BITS
DECL_RAND_BITS = 80
DECL_RAND_MAX = 1 << DECL_RAND_BITS
DECL_NONCE_BYTES = 16


def ticket_nonce(rand: int = None, bts: int = None) -> bytes:
    _rand = (int.from_bytes(os.urandom(10), "big") | 1
             if rand is None else int(rand))
    if not (0 < _rand < DECL_RAND_MAX):
        raise ValueError(f"ticket rand must satisfy 0 < rand < 2^80: {rand}")
    _bts = int(bts if bts is not None else time.time() * 1000)
    if not (0 < _bts < DECL_BTS_MAX):
        raise ValueError(f"ticket bts must satisfy 0 < bts < 2^48 (ms): {bts}")
    return _bts.to_bytes(6, "big") + _rand.to_bytes(10, "big")


def ticket_nonce_parts(nonce):
    _nc = bytes(nonce)
    if len(_nc) != DECL_NONCE_BYTES:
        raise ValueError(f"ticket number must be {DECL_NONCE_BYTES} bytes: {len(_nc)}")
    _bts = int.from_bytes(_nc[:6], "big")
    _rand = int.from_bytes(_nc[6:], "big")
    if not (0 < _bts < DECL_BTS_MAX):
        raise ValueError("ticket bts = 0 (must satisfy 0 < bts < 2^48 ms)")
    if not (0 < _rand < DECL_RAND_MAX):
        raise ValueError("ticket rand = 0 (must satisfy 0 < rand < 2^80)")
    return _bts, _rand


def _lp(b: bytes) -> bytes:
    b = bytes(b)
    if len(b) > 0xFFFF:
        raise ValueError(f"declaration field too long: {len(b)} bytes")
    return len(b).to_bytes(2, "big") + b


def declaration_payload(chain_id: str, ts: int, addr: bytes, amount: int,
                        anchor: bytes, remark: str = "",
                        offline: bool = False) -> bytes:
    _amt = int(amount)
    if not (0 < _amt < (1 << 64)):
        raise ValueError(f"declared amount must satisfy 0 < amount < 2^64: {amount}")
    _ts = int(ts)
    if not (0 <= _ts < (1 << 64)):
        raise ValueError(f"invalid declaration ts: {ts}")
    _anc = bytes(anchor)
    _want = DECL_NONCE_BYTES if offline else HASH_BYTES
    if len(_anc) != _want:
        raise ValueError(f"the declaration anchor must be {_want} bytes: {len(_anc)}")
    _flags = DECL_FLAG_OFFLINE if offline else 0
    return (DECLARE_DOMAIN + _lp(str(chain_id).encode("utf-8"))
            + bytes([_flags]) + _ts.to_bytes(8, "big")
            + _lp(addr) + _amt.to_bytes(8, "big")
            + _anc
            + _hashlib.sha256(str(remark or "").encode("utf-8")).digest())


def quote_payload(chain_id: str, addr: bytes, amount: int,
                  nonce: bytes, bts: int, remark: str = "") -> bytes:
    _amt = int(amount)
    if not (0 < _amt < (1 << 64)):
        raise ValueError(f"quote amount must satisfy 0 < amount < 2^64: {amount}")
    _nc = bytes(nonce)
    if len(_nc) != DECL_NONCE_BYTES:
        raise ValueError(f"quote nonce must be {DECL_NONCE_BYTES} bytes: {len(_nc)}")
    _bts = int(bts)
    if not (0 < _bts < (1 << 64)):
        raise ValueError(f"quote bts must satisfy 0 < bts < 2^64: {bts}")
    return (QUOTE_DOMAIN + _lp(str(chain_id).encode("utf-8"))
            + _lp(bytes(addr)) + _amt.to_bytes(8, "big")
            + _nc + _bts.to_bytes(8, "big")
            + _hashlib.sha256(str(remark or "").encode("utf-8")).digest())


def declaration_payload_v2(chain_id: str, quote_digest: bytes) -> bytes:
    _qd = bytes(quote_digest)
    if len(_qd) != 32:
        raise ValueError(f"the quote digest must be 32 bytes: {len(_qd)}")
    return (DECLARE_DOMAIN_V2 + _lp(str(chain_id).encode("utf-8")) + _qd)


class TxIn:

    def __init__(self, ref_txid: bytes, index: int, src_chain: str,
                 pubkey: bytes, permit: bytes = b"", decl=None,
                 auth: str = "secp"):
        self.ref_txid = ref_txid
        self.index = index
        self.src_chain = src_chain
        self.signer_pubkey = pubkey
        self.auth = str(auth or "secp")
        if self.auth not in ("secp", "bls"):
            raise ValueError("in[].auth can only be secp / bls")
        self.permit = permit
        self.decl = None
        if decl:
            _addr = decl.get("addr", decl.get("to"))
            self.decl = {"ts": int(decl.get("ts") or decl.get("b_ts") or 0),
                         "addr": bytes(_addr),
                         "amount": int(decl["amount"]),
                         "remark": str(decl.get("remark") or ""),
                         "offline": bool(decl.get("offline")),
                         "nonce": (bytes(decl["nonce"])
                                   if decl.get("nonce") else None),
                         "from_id": str(decl.get("from_id") or ""),
                         "b_id": str(decl.get("b_id") or ""),
                         "b_ts": int(decl.get("b_ts") or 0),
                         "b_sig": ((bytes.fromhex(decl["b_sig"])
                                    if isinstance(decl["b_sig"], str)
                                    else bytes(decl["b_sig"]))
                                   if decl.get("b_sig") else b"")}
        if self.decl and self.decl["offline"]:
            _fallback_ts = self.decl.pop("ts", None)
            if not self.decl.get("b_ts") and _fallback_ts:
                self.decl["b_ts"] = int(_fallback_ts)

    @property
    def is_declared(self) -> bool:
        return self.decl is not None

    def decl_payload(self, chain_id: str) -> bytes:
        if self.decl is None:
            raise ValueError("this input has no declaration (decl is None)")
        if self.decl.get("offline"):
            anchor = self.decl.get("nonce") or b""
            if len(anchor) != DECL_NONCE_BYTES:
                raise ValueError(
                    f"an offline declaration's nonce must be {DECL_NONCE_BYTES} bytes"
                    "(= bts/rand)")
            if self.decl.get("b_sig"):
                _q = quote_payload(chain_id, self.decl["addr"],
                                   self.decl["amount"], anchor,
                                   int(self.decl["b_ts"]),
                                   self.decl.get("remark") or "")
                return declaration_payload_v2(
                    chain_id, _hashlib.sha256(_q).digest())
        else:
            anchor = self.ref_txid
        return declaration_payload(
            chain_id, int(self.decl.get("ts") or self.decl.get("b_ts") or 0),
            self.decl["addr"],
            self.decl["amount"], anchor, self.decl.get("remark") or "",
            bool(self.decl.get("offline")))

    def sign_declaration(self, priv: int, chain_id: str):
        self.permit = sign(priv, self.decl_payload(chain_id))
        return self

    def verify_declaration(self, owner_pk: bytes, chain_id: str) -> bool:
        return verify(owner_pk, self.decl_payload(chain_id), self.permit)

    def sign_declaration_bls(self, master_priv: int, chain_id: str):
        from identity_bls import sign as _bls_sign
        if not self.decl or not self.decl.get("from_id"):
            raise ValueError("the offline declaration has no from_id (userId); it cannot be BLS-signed")
        self.permit = _bls_sign(int(master_priv), self.decl["from_id"],
                                   self.decl_payload(chain_id))
        return self

    def verify_declaration_bls(self, bls_pub: bytes, chain_id: str) -> bool:
        from identity_bls import verify as _bls_verify
        if not self.decl or not self.decl.get("from_id"):
            return False
        return _bls_verify(bls_pub, self.decl["from_id"],
                           self.decl_payload(chain_id), self.permit)

    @property
    def key(self):
        return (self.src_chain, self.ref_txid, self.index)

    def sign(self, priv: int, tx):
        if tx is None:
            raise ValueError(
                "TxIn.sign needs the owning transaction: the signature binds the txid (the whole tx),"
                "it no longer signs the (ref,index,src) triple")
        self.permit = sign(priv, permit_payload(tx))
        return self

    def verify(self, pubkey: bytes = None, tx=None) -> bool:
        if tx is None:
            raise ValueError(
                "TxIn.verify needs the owning transaction: the signature binds the txid (the whole tx),"
                "it cannot be verified from the input triple alone")
        pk = pubkey if pubkey is not None else self.signer_pubkey
        return verify(pk, permit_payload(tx), self.permit)

    def sign_full_bls(self, identity_priv_bytes: bytes, tx):
        from identity_bls import sign_with_identity_priv as _sign_with_d
        if tx is None:
            raise ValueError("sign_full_bls needs the owning transaction (it signs the txid)")
        self.auth = "bls"
        self.permit = _sign_with_d(bytes(identity_priv_bytes),
                                   permit_payload(tx))
        return self

    def verify_full_bls(self, bls_pub: bytes, identity: str, tx) -> bool:
        from identity_bls import verify as _bls_verify
        if tx is None:
            return False
        return _bls_verify(bls_pub, str(identity), permit_payload(tx),
                           self.permit)

    def to_json(self):
        d = {"ref": self.ref_txid.hex(), "index": self.index, "src": self.src_chain}
        if self.auth != "secp":
            d["auth"] = self.auth
        if self.decl is not None:
            d["permit"] = {"ts": int(self.decl.get("ts") or 0),
                           "addr": recipient_to_json(self.decl["addr"]),
                           "amount": int(self.decl["amount"]),
                           "remark": self.decl.get("remark") or "",
                           "offline": bool(self.decl.get("offline")),
                           "nonce": (self.decl["nonce"].hex()
                                     if self.decl.get("nonce") else None),
                           "from_id": self.decl.get("from_id") or "",
                           "b_id": self.decl.get("b_id") or "",
                           "b_ts": int(self.decl.get("b_ts") or 0),
                           "b_sig": (self.decl["b_sig"].hex()
                                     if self.decl.get("b_sig") else ""),
                           "signature": self.permit.hex()}
            if self.decl.get("offline"):
                d["permit"].pop("ts", None)
        elif self.permit:
            d["permit"] = self.permit.hex()
        else:
            d["permit"] = None
        return d

    def body(self):
        return {"ref": self.ref_txid.hex(), "index": self.index,
                "src": self.src_chain}

    @staticmethod
    def from_json(d):
        if "sig" in d:
            raise ValueError(
                "input fields were renamed: `in[].sig` -> `in[].permit` (and the payload's inner `sig` -> "
                "`signature`). The old names are rejected outright so one input never has two spellings.")
        _v = d.get("permit")
        decl, _permit = None, b""
        if isinstance(_v, dict):
            decl = {"ts": int(_v.get("ts") or _v.get("b_ts") or 0),
                    "addr": recipient_from_json(_v.get("addr", _v.get("to", ""))),
                    "amount": int(_v.get("amount", 0)),
                    "remark": str(_v.get("remark") or ""),
                    "offline": bool(_v.get("offline")),
                    "nonce": (bytes.fromhex(str(_v["nonce"]))
                              if _v.get("nonce") else None),
                    "from_id": str(_v.get("from_id") or ""),
                    "b_id": str(_v.get("b_id") or ""),
                    "b_ts": int(_v.get("b_ts") or 0),
                    "b_sig": (bytes.fromhex(str(_v["b_sig"]))
                              if _v.get("b_sig") else b"")}
            if decl["offline"]:
                decl.pop("ts", None)
            _permit = bytes.fromhex(str(_v.get("signature") or ""))
        elif isinstance(_v, str) and _v:
            _permit = bytes.fromhex(_v)
        o = TxIn(bytes.fromhex(d["ref"]), d["index"], d["src"], b"", decl=decl)
        o.permit = _permit
        _auth = str(d.get("auth") or "secp")
        if _auth not in ("secp", "bls"):
            raise ValueError(f"in[].auth can only be secp / bls, got {_auth!r}")
        o.auth = _auth
        return o


class TxOut:

    def __init__(self, amount: int, pubkey: bytes, dst: str):
        self.amount, self.addr, self.dst = amount, pubkey, dst

    def to_json(self):
        return {"amount": self.amount,
                "addr": recipient_to_json(self.addr), "dst": self.dst}

    @staticmethod
    def from_json(d):
        if not d.get("dst"):
            raise ValueError("output is missing dst (the destination chain must not be empty)")
        _to = d.get("addr", d.get("pubkey"))
        if _to is None:
            raise ValueError("output is missing addr (the recipient address)")
        return TxOut(d["amount"], recipient_from_json(_to), d["dst"])


class Transaction:
    def __init__(self, inputs: list, outputs: list, remark: str = "", auth=None,
                 chain_id: str = "", ts: int = 0):
        self.inputs, self.outputs, self.remark, self.auth = inputs, outputs, remark, auth
        self.ts = int(ts)
        self.chain_id = chain_id
        self.is_mint = False
        self.is_burn = False
        self.txid = self.compute_txid()

    def compute_txid(self) -> bytes:
        return fq_to_bytes(blake3_hash(
            txid_elems(self.chain_id, self.inputs, self.outputs,
                       self.auth, self.ts)))

    def sign_inputs(self, priv: int):
        for i in self.inputs:
            i.sign(priv, self)
        return self

    def to_json(self):
        d = {"chain_id": self.chain_id, "remark": self.remark,
             "ts": self.ts, "txid": self.txid.hex(),
             "in": [i.to_json() for i in self.inputs],
             "out": [o.to_json() for o in self.outputs]}
        if self.auth:
            d["auth"] = {k: v for k, v in self.auth.items() if k != "spv"}
        return d

    @staticmethod
    def from_json(d):
        _a = d.get("auth")
        if isinstance(_a, dict) and "spv" in _a:
            _a = {k: v for k, v in _a.items() if k != "spv"}
        return Transaction([TxIn.from_json(i) for i in d["in"]],
                           [TxOut.from_json(o) for o in d["out"]],
                           d.get("remark", d.get("label", "")), _a,
                           chain_id=d.get("chain_id", ""),
                           ts=int(d.get("ts") or 0))


class UTXO:

    def __init__(self, chain_id: str, txid: bytes, index: int,
                 amount: int, pubkey: bytes, dst: str, slot=None):
        self.chain_id, self.txid, self.index = chain_id, txid, index
        self.amount, self.addr, self.dst = amount, pubkey, dst
        self.slot = slot

    def key(self):
        return (self.chain_id, self.txid, self.index)

    def to_json(self):
        d = {"chain_id": self.chain_id, "txid": self.txid.hex(), "index": self.index,
             "amount": self.amount,
             "addr": recipient_to_json(self.addr), "dst": self.dst}
        if self.slot is not None:
            d["slot"] = self.slot
        return d


class Block:

    def __init__(self, chain_id: str, height: int, txs: list, prev_hash: bytes,
                 ts: int = None):
        self.chain_id, self.height, self.txs = chain_id, height, txs
        self.prev_hash = prev_hash
        self.ts = int(time.time()) if ts is None else int(ts)
        if not txs:
            raise ValueError("a block must contain at least one tx; empty blocks are not allowed (txroot must not be 00*32)")
        self.txroot = tx_tree_root_sparse([t.txid.hex() for t in txs])
        self.hash = None
        self.proof = None
        self.mark = None

    def leaves(self):
        return [t.txid.hex() for t in self.txs]

    @property
    def prev_hex(self) -> str:
        return self.prev_hash if isinstance(self.prev_hash, str) else self.prev_hash.hex()

    def core(self) -> dict:
        return {"chain_id": self.chain_id, "height": self.height,
                "prev": self.prev_hex, "txroot": self.txroot,
                "ts": int(self.ts)}

    def compute_hash(self) -> bytes:
        return block_header_hash(self.core())

    def header(self) -> dict:
        return self.core() | {"hash": self.hash.hex()}


def _is_loopback(addr) -> bool:
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(addr).split("%")[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


class RequestTimeout(Exception):
    pass


class JSONHandler(BaseHTTPRequestHandler):
    routes = {}
    _internal_only = None
    _GUARD_ENV = "DEMO_INTERNAL_GUARD"
    timeout = 30
    total_deadline = 60
    no_slow_log_paths = frozenset({"/mine"})
    slow_log_sec = 2.0

    def setup(self):
        super().setup()
        self._t_start = time.monotonic()

    def _left(self) -> float:
        return float(self.total_deadline) - (time.monotonic() - self._t_start)

    def _check_deadline(self, stage: str) -> None:
        if self._left() <= 0:
            raise RequestTimeout(f"{stage} exceeded the {self.total_deadline}s request deadline")

    def handle_one_request(self):
        _t = time.monotonic()
        super().handle_one_request()
        _dt = time.monotonic() - _t
        if _dt >= self.slow_log_sec and \
                self.path.split("?")[0] not in getattr(self, "no_slow_log_paths", ()):
            _what = (f"{getattr(self, 'command', '?')} {getattr(self, 'path', '?')}"
                     if getattr(self, "command", None) else
                     f"(no request; peer {self.client_address[0]}:{self.client_address[1]})")
            print(f"[web] slow request {_what}: {_dt:.1f}s "
                  f"(deadline {self.total_deadline}s)", flush=True)

    def log_message(self, *a):
        pass

    def _is_internal_hit(self, path: str) -> bool:
        spec = self._internal_only
        if not spec:
            return False
        if os.environ.get(self._GUARD_ENV, "") in ("0", "false", "False", "off"):
            return False
        if _is_loopback(self.client_address[0]):
            return False
        if spec == "*":
            return True
        p = path[3:] if path.startswith("/v1/") else path
        return p in spec

    def _send(self, obj, code=200):
        if isinstance(obj, tuple) and len(obj) == 2 and isinstance(obj[1], int):
            obj, code = obj
        if isinstance(obj, str):
            body = obj.encode()
            ctype = "text/html; charset=utf-8"
        else:
            body = json.dumps(obj).encode()
            ctype = "application/json"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send({})

    def _reject_internal(self, path):
        print(f"[web] rejected a non-loopback access to an internal endpoint: {path} "
              f"from {self.client_address[0]}", flush=True)
        self._send({"ok": False,
                    "error": "internal endpoints only accept loopback (127.0.0.1) clients"
                             " (node-to-node plane, not exposed to the LAN)",
                    "code": "LOOPBACK_ONLY", "retryable": False}, 403)

    _CONFLICT_CODES = {"UTXO_SPENT", "CCO_CONSUMED",
                       "DUPLICATE_TX", "CCI_MISSING", "MEMPOOL_CONFLICT"}

    def _fail(self, e, path):
        try:
            traceback.print_exc()
        except Exception:
            pass
        print(f"[ERR] {path}: {type(e).__name__}: {e}", flush=True)
        code = getattr(e, "code", None)
        retryable = bool(getattr(e, "retryable", False))
        status = getattr(e, "http_status", None)
        if isinstance(e, PermissionError):
            status, code = 403, code or "FORBIDDEN"
        elif isinstance(e, urllib.error.HTTPError):
            status = int(e.code) if 400 <= int(e.code) < 600 else 502
            code = code or "UPSTREAM_HTTP"
            retryable = int(e.code) >= 500
        elif isinstance(e, urllib.error.URLError):
            status, code, retryable = 503, code or "UPSTREAM_UNREACHABLE", True
        elif isinstance(e, (ConnectionError, TimeoutError)):
            status, code, retryable = 503, code or "UPSTREAM_UNREACHABLE", True
        elif isinstance(e, json.JSONDecodeError):
            status, code = 400, code or "BAD_JSON"
        elif isinstance(e, (KeyError, ValueError, TypeError)):
            status, code = 400, code or "BAD_REQUEST"
        if not status:
            status = 409 if code in self._CONFLICT_CODES else (400 if code else 500)
        if code in self._CONFLICT_CODES:
            status = 409
        return ({"ok": False, "error": str(e) or type(e).__name__,
                 "code": code or "INTERNAL", "type": type(e).__name__,
                 "retryable": retryable}, status)

    def do_GET(self):
        path = self.path.split("?")[0]
        if self._is_internal_hit(path):
            self._reject_internal(path)
            return
        fn = self.routes.get(("GET", path))
        if fn:
            try:
                if path.rstrip("/").endswith("state_snapshot"):
                    with POST_LOCK:
                        self._send(fn(self))
                else:
                    self._send(fn(self))
            except Exception as e:
                self._send(*self._fail(e, path))
        else:
            self._send({"ok": False, "error": "not found",
                        "code": "NOT_FOUND", "retryable": False}, 404)

    def _read_chunked(self) -> bytes:
        out = bytearray()
        while True:
            self._check_deadline("chunked body read")
            _rd = getattr(self.rfile, "read1", self.rfile.read)
            _lb = bytearray()
            while not _lb.endswith(b"\n"):
                self._check_deadline("chunked size line")
                _b1 = _rd(1)
                if not _b1:
                    raise ValueError("incomplete chunked request body (connection closed early)")
                _lb += _b1
                if len(_lb) > 64:
                    raise ValueError("invalid chunked length line (too long)")
            line = bytes(_lb)
            if not line:
                raise ValueError("incomplete chunked request body (connection closed early)")
            try:
                size = int(line.split(b";")[0].strip() or b"0", 16)
            except ValueError:
                raise ValueError(f"invalid chunked length: {line[:16]!r}")
            if size < 0:
                raise ValueError("invalid chunked length (negative)")
            if size == 0:
                while True:
                    t = self.rfile.readline(1024)
                    if t in (b"\r\n", b"\n", b""):
                        break
                break
            if len(out) + size > MAX_BODY_BYTES:
                raise BodyTooLarge()
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                raise ValueError("incomplete chunked request body (short chunk read)")
            out += chunk
            self.rfile.read(2)
        return bytes(out)

    def _read_body(self) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower().strip()
        if "chunked" in te:
            return self._read_chunked()
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n < 0:
            n = 0
        if n > MAX_BODY_BYTES:
            raise BodyTooLarge()
        if not n:
            return b""
        buf = bytearray()
        while len(buf) < n:
            self._check_deadline("body read")
            _rd = getattr(self.rfile, "read1", self.rfile.read)
            chunk = _rd(min(65536, n - len(buf)))
            if not chunk:
                raise ValueError("incomplete request body (connection closed early)")
            buf += chunk
        return bytes(buf)

    def do_POST(self):
        path = self.path.split("?")[0]
        if self._is_internal_hit(path):
            self._reject_internal(path)
            return
        fn = self.routes.get(("POST", path))
        if fn:
            try:
                body = json.loads(self._read_body() or b"{}")
                with POST_LOCK:
                    self._send(fn(self, body))
            except RequestTimeout as e:
                self._send({"ok": False, "code": "REQUEST_TIMEOUT",
                            "error": str(e), "retryable": True}, 408)
            except BodyTooLarge:
                self._send({"ok": False, "code": "BODY_TOO_LARGE",
                            "error": f"request body too large: > {MAX_BODY_BYTES}",
                            "retryable": False}, 413)
            except Exception as e:
                self._send(*self._fail(e, path))
        else:
            self._send({"ok": False, "error": "not found",
                        "code": "NOT_FOUND", "retryable": False}, 404)


def serve(port: int, routes: dict, host: str = "127.0.0.1", internal_only=None,
          threaded: bool = True, timeout: int = None, deadline: int = None):
    cls = type("H", (JSONHandler,), {"routes": routes,
                                     "_internal_only": internal_only})
    if timeout is not None:
        cls.timeout = int(timeout)
    if deadline is not None:
        cls.total_deadline = int(deadline)
    ThreadingHTTPServer.request_queue_size = 128
    HTTPServer.request_queue_size = 128
    if threaded:
        ThreadingHTTPServer.daemon_threads = True
        ThreadingHTTPServer.allow_reuse_address = True
        srv = ThreadingHTTPServer((host, port), cls)
    else:
        HTTPServer.allow_reuse_address = True
        srv = HTTPServer((host, port), cls)
    print(f"[web] listening on http://{host}:{port}"
          + ("  (single-threaded)" if not threaded else "")
          + ("  (internal endpoints are loopback-only)" if internal_only else ""), flush=True)
    srv.serve_forever()

import sys as _sys
for _s in (_sys.stdout, _sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
