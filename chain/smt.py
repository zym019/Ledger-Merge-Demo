#!/usr/bin/env python3
import hashlib  # noqa: F401  (kept for importers that reach for it)

from zkcore.hashing import HASH_BYTES, hash_bytes

EMPTY = b"\x00" * HASH_BYTES
LEAF_TAG = b"\x00"
NODE_TAG = b"\x01"
DEPTH = 16

_KEY_TAG = b"smt/key/v1\x00"
_VAL_TAG = b"smt/val/v1\x00"


class SmtError(ValueError):
    pass


def _digest(data: bytes) -> bytes:
    return hash_bytes(bytes(data)).to_bytes(HASH_BYTES, "little")


def key_hash(key) -> bytes:
    if isinstance(key, str):
        key = key.encode()
    return _digest(_KEY_TAG + bytes(key))


def value_hash(value) -> bytes:
    if isinstance(value, str):
        value = value.encode()
    return _digest(_VAL_TAG + bytes(value))


def leaf_hash(items) -> bytes:
    if not items:
        raise SmtError("an empty bucket has no leaf hash")
    items = sorted(items, key=lambda kv: kv[0])
    parts = [LEAF_TAG, bytes([len(items)])]
    for kh, vh in items:
        parts += [kh, vh]
    return _digest(b"".join(parts))


def branch_hash(d: int, bm: int, kids) -> bytes:
    if not 0 <= d < DEPTH:
        raise SmtError(f"branch depth must be within 0..{DEPTH - 1}: {d}")
    if not 0 <= bm < (1 << 16):
        raise SmtError(f"bitmap must be 16 bits: {bm:#x}")
    parts = [NODE_TAG, bytes([d]), bm.to_bytes(2, "big")]
    for k in kids:
        parts.append(k if k is not None else EMPTY)
    return _digest(b"".join(parts))


def record_hash(rec: dict) -> bytes:
    if rec.get("t") == "val":
        try:
            return value_hash(bytes.fromhex(rec.get("data") or ""))
        except ValueError as e:
            raise SmtError(f"invalid value-page data: {e}")
    if rec.get("t") == "leaf":
        raw = rec.get("items") or []
        items = []
        for it in raw:
            try:
                items.append((bytes.fromhex(it[0]), bytes.fromhex(it[1])))
            except (TypeError, IndexError, ValueError) as e:
                raise SmtError(f"invalid leaf-record item: {e}")
        return leaf_hash(items)
    if rec.get("t") == "branch":
        d = rec.get("d")
        bm = rec.get("bm")
        kids = []
        for k in rec.get("kids") or []:
            kids.append(bytes.fromhex(k) if k else None)
        if len(kids) != 16:
            raise SmtError("a branch record must have 16 child bits")
        return branch_hash(d, bm, kids)
    raise SmtError(f"unknown record type: {rec.get('t')!r}")


def _nib(kh: bytes, d: int) -> int:
    b = kh[d >> 1]
    return (b >> 4) if (d & 1) == 0 else (b & 0xF)


def _hex_or_none(b):
    return b.hex() if b else None



def _leaf(items) -> dict:
    items = sorted(items, key=lambda kv: kv[0])
    return {"t": "leaf", "items": items, "h": leaf_hash(items)}


def _branch(d: int, kids: list) -> dict:
    bm = 0
    for i, k in enumerate(kids):
        if k is not None:
            bm |= 1 << i
    hs = [(k["h"] if k is not None else EMPTY) for k in kids]
    return {"t": "branch", "d": d, "bm": bm, "kids": kids,
            "h": branch_hash(d, bm, hs)}


class Tree:
    def __init__(self):
        self._root = None

    @property
    def root(self) -> bytes:
        return self._root["h"] if self._root is not None else EMPTY

    @property
    def root_hex(self) -> str:
        return self.root.hex()

    def get(self, key):
        kh = key_hash(key)
        n = self._root
        for d in range(DEPTH):
            if n is None:
                return None
            i = _nib(kh, d)
            if not (n["bm"] >> i) & 1:
                return None
            n = n["kids"][i]
        if n is None:
            return None
        for _kh, vh in n["items"]:
            if _kh == kh:
                return vh
        return None

    def put(self, key, value) -> bytes:
        self._root = self._put(self._root, key_hash(key), value_hash(value), 0)
        return self.root

    def delete(self, key) -> bytes:
        self._root = self._del(self._root, key_hash(key), 0)
        return self.root

    def _put(self, n, kh, vh, d):
        if d == DEPTH:
            items = [it for it in (n["items"] if n else []) if it[0] != kh]
            items.append((kh, vh))
            return _leaf(items)
        kids = list(n["kids"]) if n is not None else [None] * 16
        i = _nib(kh, d)
        kids[i] = self._put(kids[i], kh, vh, d + 1)
        return None if all(k is None for k in kids) else _branch(d, kids)

    def _del(self, n, kh, d):
        if n is None:
            return None
        if d == DEPTH:
            items = [it for it in n["items"] if it[0] != kh]
            return _leaf(items) if items else None
        i = _nib(kh, d)
        if not (n["bm"] >> i) & 1:
            return n
        kids = list(n["kids"])
        kids[i] = self._del(kids[i], kh, d + 1)
        return None if all(k is None for k in kids) else _branch(d, kids)

    def prove(self, key) -> dict:
        kh = key_hash(key)
        levels, n = [], self._root
        for d in range(DEPTH):
            if n is None:
                return {"key": kh.hex(), "levels": levels, "tail": None}
            levels.append({"d": d, "bm": n["bm"],
                           "kids": [_hex_or_none(k["h"] if k is not None else None)
                                    for k in n["kids"]]})
            i = _nib(kh, d)
            if not (n["bm"] >> i) & 1:
                return {"key": kh.hex(), "levels": levels, "tail": None}
            n = n["kids"][i]
        return {"key": kh.hex(), "levels": levels,
                "tail": None if n is None else
                {"items": [[a.hex(), b.hex()] for a, b in n["items"]]}}

    def nodes(self) -> dict:
        out = {}

        def walk(n):
            if n is None or n["h"].hex() in out:
                return
            if n["t"] == "leaf":
                out[n["h"].hex()] = {"t": "leaf",
                                     "items": [[a.hex(), b.hex()] for a, b in n["items"]]}
                return
            out[n["h"].hex()] = {"t": "branch", "d": n["d"], "bm": n["bm"],
                                 "kids": [_hex_or_none(k["h"] if k is not None else None)
                                          for k in n["kids"]]}
            for k in n["kids"]:
                walk(k)

        walk(self._root)
        return out



def _parse(proof: dict):
    try:
        kh = bytes.fromhex(proof["key"])
    except (KeyError, TypeError, ValueError) as e:
        raise SmtError(f"invalid proof.key: {e}")
    if len(kh) != HASH_BYTES:
        raise SmtError(f"proof.key must be {HASH_BYTES} bytes")
    levels = proof.get("levels")
    if not isinstance(levels, list):
        raise SmtError("proof.levels must be an array")
    if len(levels) > DEPTH:
        raise SmtError(f"more levels than the depth {DEPTH}")
    tail = proof.get("tail")
    items = None
    if tail is not None:
        raw = tail.get("items") if isinstance(tail, dict) else None
        if not isinstance(raw, list) or not raw:
            raise SmtError("tail.items must be a non-empty array")
        items = []
        for it in raw:
            try:
                a, b = bytes.fromhex(it[0]), bytes.fromhex(it[1])
            except (TypeError, IndexError, ValueError):
                raise SmtError("invalid tail.items element")
            if len(a) != HASH_BYTES or len(b) != HASH_BYTES:
                raise SmtError(f"tail.items key/value hashes must be {HASH_BYTES} bytes")
            items.append((a, b))
        if items != sorted(items, key=lambda kv: kv[0]):
            raise SmtError("tail.items is not sorted by key_hash ascending (the bucket-leaf hashing rule)")
        if len({a for a, _ in items}) != len(items):
            raise SmtError("tail.items has duplicate keys")
    return kh, levels, items


def _kids(lv):
    kids = lv.get("kids")
    if not isinstance(kids, list) or len(kids) != 16:
        raise SmtError("each level must have 16 kids")
    out = []
    for k in kids:
        if k is None:
            out.append(None)
            continue
        b = bytes.fromhex(k)
        if len(b) != HASH_BYTES:
            raise SmtError(f"child hashes must be {HASH_BYTES} bytes")
        out.append(b)
    return out


def _check_levels(levels):
    for idx, lv in enumerate(levels):
        d = lv.get("d")
        if d != idx:
            raise SmtError(f"level {idx} should have depth {idx}, got {d!r}")
        if not 0 <= lv.get("bm", -1) < (1 << 16):
            raise SmtError(f"invalid bitmap at level {idx}: {lv.get('bm')!r}")


def verify(root, proof: dict) -> dict:
    kh, levels, items = _parse(proof)
    _check_levels(levels)
    if items is not None and len(levels) != DEPTH:
        raise SmtError("with a bucket leaf the level count must be exactly 16")

    cur = leaf_hash(items) if items is not None else EMPTY
    for idx in range(len(levels) - 1, -1, -1):
        lv = levels[idx]
        i = _nib(kh, idx)
        kids = _kids(lv)
        bit = (lv["bm"] >> i) & 1
        last = idx == len(levels) - 1
        if items is None:
            if last:
                if bit:
                    raise SmtError("the endpoint is an empty slot, but the bitmap claims it has a child")
                kids[i] = EMPTY
            else:
                if not bit:
                    raise SmtError(f"path bit not set at level {idx}")
                kids[i] = cur
        else:
            if not bit:
                raise SmtError(f"path bit not set at level {idx}")
            kids[i] = cur
        cur = branch_hash(idx, lv["bm"], kids)

    want = bytes.fromhex(root) if isinstance(root, str) else root
    if len(want) != HASH_BYTES:
        raise SmtError(f"root must be {HASH_BYTES} bytes")
    if cur != want:
        raise SmtError("root mismatch")
    exists = items is not None and any(a == kh for a, _ in items)
    return {"exists": exists,
            "value": next((b for a, b in (items or []) if a == kh), None)}


def apply(root, proof: dict, new_value=None, is_hash: bool = False) -> dict:
    kh, levels, items = _parse(proof)
    verify(root, proof)

    if new_value is None:
        new_items = [it for it in (items or []) if it[0] != kh] if items else None
        if new_items == items:
            return {"root": (root if isinstance(root, str) else root.hex()),
                    "records": {}, "changed": False}
    else:
        nvh = new_value if is_hash else value_hash(new_value)
        if not isinstance(nvh, bytes) or len(nvh) != HASH_BYTES:
            raise SmtError("with is_hash=True new_value must be a 32B value hash")
        new_items = [it for it in (items or []) if it[0] != kh]
        new_items.append((kh, nvh))
        new_items.sort(key=lambda kv: kv[0])

    records = {}
    cur = leaf_hash(new_items) if new_items else EMPTY
    if new_items:
        records[cur.hex()] = {"t": "leaf",
                              "items": [[a.hex(), b.hex()] for a, b in new_items]}
    chain = [dict(lv) for lv in levels]
    for d in range(len(chain), DEPTH):
        chain.append({"d": d, "bm": 0, "kids": [None] * 16})
    for idx in range(DEPTH - 1, -1, -1):
        lv = chain[idx]
        i = _nib(kh, idx)
        kids = _kids(lv)
        kids[i] = cur
        bm = 0
        for j, k in enumerate(kids):
            if k is not None and k != EMPTY:
                bm |= 1 << j
        if bm == 0:
            cur = EMPTY
            continue
        cur = branch_hash(idx, bm, kids)
        records[cur.hex()] = {"t": "branch", "d": idx, "bm": bm,
                              "kids": [_hex_or_none(k) for k in kids]}

    return {"root": cur.hex(), "records": records, "changed": True}
