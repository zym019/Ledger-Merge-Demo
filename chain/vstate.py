
import json

import smt
from zkcore.hashing import HASH_BYTES
HASH_HEX_LEN = HASH_BYTES * 2
ZERO_HEX = "00" * HASH_BYTES

__all__ = ["Ledger", "DictLedger", "PagedLedger", "as_ledger"]


def _nk(k) -> str:
    return k.lower() if isinstance(k, str) else bytes(k).hex()


class Ledger:

    supports_full_state = True

    def get_utxo(self, key: str):
        raise NotImplementedError

    def has_utxo(self, key: str) -> bool:
        raise NotImplementedError

    def has_xout(self, key: str) -> bool:
        raise NotImplementedError

    def has_xin(self, key: str) -> bool:
        raise NotImplementedError

    def has_auth(self, leaf: str) -> bool:
        raise NotImplementedError

    @property
    def balance(self) -> int:
        raise NotImplementedError

    def put_utxo(self, key: str, rec: dict) -> None:
        raise NotImplementedError

    def pop_utxo(self, key: str):
        raise NotImplementedError

    def add_xout(self, key: str) -> None:
        raise NotImplementedError

    def add_xin(self, key: str, src_chain: str) -> None:
        raise NotImplementedError

    def add_auth(self, leaf: str) -> None:
        raise NotImplementedError

    def set_balance(self, v: int) -> None:
        raise NotImplementedError

    def to_dict(self) -> dict:
        raise NotImplementedError

    def state_root(self) -> str:
        raise NotImplementedError


class DictLedger(Ledger):

    __slots__ = ("_u", "_xo", "_xi", "_aa", "_bal")

    def __init__(self, utxos=None, xout=None, xin=None, auths=None, balance=0):
        self._u = {str(k): dict(v) for k, v in (utxos or {}).items()}
        self._xo = {_nk(k) for k in (xout or ())}
        self._xi = {_nk(k): str(s) for k, s in (xin or {}).items()}
        self._aa = {_nk(a) for a in (auths or ())}
        self._bal = int(balance)

    @classmethod
    def from_dict(cls, d) -> "DictLedger":
        d = d or {}
        xi = {}
        for it in (d.get("xin_seen") or ()):
            if isinstance(it, (list, tuple)) and len(it) == 2:
                xi[_nk(it[0])] = str(it[1])
            else:
                xi[_nk(it)] = ""
        return cls(d.get("utxos") or {}, d.get("xout_seen") or (), xi,
                   d.get("used_auths") or (), d.get("balance", 0))

    def dup(self) -> "DictLedger":
        return DictLedger(self._u, self._xo,
                          {k: v for k, v in self._xi.items()}, self._aa, self._bal)

    def get_utxo(self, key):
        return self._u.get(key)

    def has_utxo(self, key):
        return key in self._u

    def has_xout(self, key):
        return key in self._xo

    def has_xin(self, key):
        return key in self._xi

    def has_auth(self, leaf):
        return leaf in self._aa

    @property
    def balance(self):
        return self._bal

    def put_utxo(self, key, rec):
        self._u[key] = rec

    def pop_utxo(self, key):
        return self._u.pop(key, None)

    def add_xout(self, key):
        self._xo.add(key)

    def add_xin(self, key, src_chain):
        self._xi[key] = str(src_chain)

    def add_auth(self, leaf):
        self._aa.add(leaf)

    def set_balance(self, v):
        self._bal = int(v)

    def to_dict(self):
        return {"utxos": self._u,
                "xout_seen": sorted(self._xo),
                "xin_seen": sorted([h, s] for h, s in self._xi.items()),
                "balance": self._bal,
                "used_auths": sorted(self._aa)}


class LedgerUnavailable(RuntimeError):
    pass


_PFX_U, _PFX_O, _PFX_I, _PFX_A = "u:", "o:", "i:", "a:"
_K_BAL = "b:"


def _utxo_val(rec: dict) -> bytes:
    return json.dumps(rec, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode()


class PagedLedger(Ledger):

    supports_full_state = False

    __slots__ = ("_root", "_get", "_ov", "height", "_cache", "reads", "writes")

    def __init__(self, root: str, get_node=None, height: int = 0, overlay=None):
        self._root = str(root).lower()
        if len(self._root) != HASH_HEX_LEN:
            raise ValueError(f"root must be {HASH_HEX_LEN} hex ({HASH_BYTES}B)")
        self._get = get_node
        self._ov = dict(overlay or {})
        self.height = int(height)
        self._cache = {}
        self.reads = 0
        self.writes = 0

    @classmethod
    def empty(cls, get_node=None, height: int = 0) -> "PagedLedger":
        return cls(smt.EMPTY.hex(), get_node=get_node, height=height)

    @classmethod
    def from_state(cls, state: dict, get_node=None, height: int = 0) -> "PagedLedger":
        d = DictLedger.from_dict(state)
        led = cls.empty(get_node=get_node, height=height)
        for k, rec in d._u.items():
            led.put_utxo(k, rec)
        for k in d._xo:
            led.add_xout(k)
        for k, src in d._xi.items():
            led.add_xin(k, src)
        for leaf in d._aa:
            led.add_auth(leaf)
        led.set_balance(d.balance)
        return led

    def _node(self, h: str):
        rec = self._ov.get(h)
        if rec is not None:
            return rec
        if self._get is None:
            return None
        return self._get(h)

    def _proof(self, tkey: str) -> dict:
        from smt import DEPTH, EMPTY, key_hash, _nib
        kh = key_hash(tkey)
        levels, h = [], self._root
        empty = EMPTY.hex()
        for d in range(DEPTH):
            if h == empty:
                return {"key": kh.hex(), "levels": levels, "tail": None}
            rec = self._node(h)
            if rec is None:
                raise LedgerUnavailable(f"missing page {h[:16]}... (key {tkey[:24]})")
            if rec["t"] == "leaf":
                return {"key": kh.hex(), "levels": levels,
                        "tail": {"items": rec["items"]}}
            if rec["d"] != d:
                raise LedgerUnavailable(f"node depth {rec['d']} != level {d}")
            levels.append({"d": d, "bm": rec["bm"], "kids": list(rec["kids"])})
            i = _nib(kh, d)
            if not (rec["bm"] >> i) & 1:
                return {"key": kh.hex(), "levels": levels, "tail": None}
            h = rec["kids"][i]
        rec = self._node(h) if h != empty else None
        return {"key": kh.hex(), "levels": levels,
                "tail": ({"items": rec["items"]} if rec and rec["t"] == "leaf" else None)}

    def _val(self, vh_hex: str) -> bytes:
        rec = self._node(vh_hex)
        if rec is None:
            raise LedgerUnavailable(f"missing value page {vh_hex[:16]}...")
        if rec.get("t") != "val":
            raise LedgerUnavailable(f"page {vh_hex[:16]}... is not a value page ({rec.get('t')})")
        data = bytes.fromhex(rec.get("data") or "")
        if smt.value_hash(data).hex() != vh_hex:
            raise LedgerUnavailable(f"value page content does not match its hash {vh_hex[:16]}...")
        return data

    def _read(self, tkey: str):
        if tkey in self._cache:
            return self._cache[tkey]
        pf = self._proof(tkey)
        got = smt.verify(self._root, pf)
        val = self._val(got["value"].hex()) if got["exists"] else None
        self._cache[tkey] = val
        self.reads += 1
        return val

    def _write(self, tkey: str, value) -> None:
        pf = self._proof(tkey)
        vh = None
        if value is not None:
            raw = value if isinstance(value, bytes) else bytes(value)
            vh = smt.value_hash(raw)
            self._ov[vh.hex()] = {"t": "val", "data": raw.hex()}
        res = smt.apply(self._root, pf, vh, is_hash=True)
        if res.get("changed"):
            self._root = res["root"]
            self._ov.update(res.get("records") or {})
            self.writes += 1
        self._cache[tkey] = value

    def get_utxo(self, key):
        v = self._read(_PFX_U + key)
        return json.loads(v.decode()) if v is not None else None

    def has_utxo(self, key):
        return self._read(_PFX_U + key) is not None

    def has_xout(self, key):
        return self._read(_PFX_O + key) is not None

    def has_xin(self, key):
        return self._read(_PFX_I + key) is not None

    def has_auth(self, leaf):
        return self._read(_PFX_A + leaf) is not None

    @property
    def balance(self):
        v = self._read(_K_BAL)
        return int.from_bytes(v, "big") if v else 0

    def put_utxo(self, key, rec):
        self._write(_PFX_U + key, _utxo_val(rec))

    def pop_utxo(self, key):
        rec = self.get_utxo(key)
        if rec is None:
            return None
        self._write(_PFX_U + key, None)
        return rec

    def add_xout(self, key):
        self._write(_PFX_O + key, b"1")

    def add_xin(self, key, src_chain):
        self._write(_PFX_I + key, str(src_chain).encode())

    def add_auth(self, leaf):
        self._write(_PFX_A + leaf, b"1")

    def set_balance(self, v):
        self._write(_K_BAL, int(v).to_bytes(8, "big"))

    def state_root(self) -> str:
        return self._root

    def dirty_nodes(self) -> dict:
        return dict(self._ov)

    def to_dict(self):
        raise RuntimeError(
            "a paged ledger cannot materialize the full state (section 4.3): use state_root();"
            "for a full ledger use DictLedger")


def as_ledger(v) -> Ledger:
    if v is None:
        return DictLedger()
    if isinstance(v, DictLedger):
        return v.dup()
    if isinstance(v, Ledger):
        return v
    return DictLedger.from_dict(v)
