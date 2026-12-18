#!/usr/bin/env python3
import hashlib
import json
import os
import tempfile

import smt
from zkcore.hashing import HASH_BYTES
HASH_HEX_LEN = HASH_BYTES * 2
ZERO_HEX = "00" * HASH_BYTES

PAGE_BYTES = 4096


class PageError(RuntimeError):
    pass


class FuturePage(PageError):
    pass


class PageStore:
    def __init__(self, root_dir: str, seal, unseal, height: int = 0):
        self.root = root_dir
        self._seal = seal
        self._unseal = unseal
        self.height = int(height)
        self.reads = 0
        self.writes = 0

    def page_path(self, h: str) -> str:
        h = str(h).lower()
        if len(h) != HASH_HEX_LEN:
            raise PageError(f"a page hash must be {HASH_HEX_LEN} hex: {h[:16]}...")
        return os.path.join(self.root, h[:2], h + ".pg")

    def put_node(self, h: str, rec: dict, height: int = None) -> None:
        h = str(h).lower()
        rec = _norm(rec)
        want = smt.record_hash(rec).hex()
        if want != h:
            raise PageError(f"record hash does not match the page name: {want[:16]}... != {h[:16]}...")
        payload = json.dumps({"v": 1, "h": h, "ht": int(self.height if height is None
                                                       else height),
                              "node": rec},
                             sort_keys=True, separators=(",", ":")).encode()
        blob = self._seal(payload)
        if len(blob) > PAGE_BYTES:
            raise PageError(f"page exceeds {PAGE_BYTES} bytes ({len(blob)}) --"
                            f"16 children per branch is the maximum, so the record shape is wrong")
        p = self.page_path(h)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".pg.")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
            _fsync_dir(os.path.dirname(p))
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        self.writes += 1

    def get_node(self, h: str, max_height: int = None) -> dict:
        h = str(h).lower()
        p = self.page_path(h)
        try:
            with open(p, "rb") as f:
                blob = f.read()
        except OSError as e:
            raise PageError(f"page missing/unreadable: {h[:16]}... ({e.__class__.__name__})")
        try:
            payload = self._unseal(blob)
        except Exception as e:
            raise PageError(f"page unseal failed: {type(e).__name__}: {e}")
        try:
            obj = json.loads(payload.decode())
        except (UnicodeDecodeError, ValueError) as e:
            raise PageError(f"page payload is not JSON: {e}")
        if obj.get("h") != h:
            raise PageError(f"page hash does not match the page name: {obj.get('h')}... != {h[:16]}...")
        rec = obj.get("node") or {}
        want = smt.record_hash(rec).hex()
        if want != h:
            raise PageError(f"recomputed page hash mismatch: {want[:16]}... != {h[:16]}...")
        mx = self.height if max_height is None else int(max_height)
        if int(obj.get("ht") or 0) > mx:
            raise FuturePage(f"page tag {obj.get('ht')} is above the current height {mx}: {h[:16]}...")
        self.reads += 1
        return rec

    def has(self, h: str) -> bool:
        return os.path.exists(self.page_path(h))

    def prove(self, root: str, key) -> dict:
        kh = smt.key_hash(key)
        levels, h = [], str(root).lower()
        empty = smt.EMPTY.hex()
        for d in range(smt.DEPTH):
            if h == empty:
                return {"key": kh.hex(), "levels": levels, "tail": None}
            rec = self.get_node(h)
            if rec["t"] == "leaf":
                return {"key": kh.hex(), "levels": levels,
                        "tail": {"items": rec["items"]}}
            if rec["d"] != d:
                raise PageError(f"node depth {rec['d']} != level {d} (was the page moved?)")
            levels.append({"d": d, "bm": rec["bm"], "kids": list(rec["kids"])})
            i = smt._nib(kh, d)
            if not (rec["bm"] >> i) & 1:
                return {"key": kh.hex(), "levels": levels, "tail": None}
            h = rec["kids"][i]
        if h == empty:
            return {"key": kh.hex(), "levels": levels, "tail": None}
        rec = self.get_node(h)
        return {"key": kh.hex(), "levels": levels,
                "tail": {"items": rec["items"]} if rec["t"] == "leaf" else None}

    def sync(self, tree, height: int = None) -> int:
        if height is not None:
            self.height = int(height)
        n = 0
        for h, rec in tree.nodes().items():
            if not self.has(h):
                self.put_node(h, rec)
                n += 1
        return n


def _norm(rec: dict) -> dict:
    if rec.get("t") == "val":
        d = rec.get("data")
        return {"t": "val", "data": d.hex() if isinstance(d, bytes) else str(d)}
    if rec.get("t") == "leaf":
        items = rec.get("items") or []
        out = []
        for it in items:
            a, b = it[0], it[1]
            out.append([a.hex() if isinstance(a, bytes) else str(a),
                        b.hex() if isinstance(b, bytes) else str(b)])
        out.sort(key=lambda kv: kv[0])
        return {"t": "leaf", "items": out}
    if rec.get("t") == "branch":
        kids = []
        for k in rec.get("kids") or []:
            if k is None or k is smt.EMPTY:
                kids.append(None)
            elif isinstance(k, bytes):
                kids.append(k.hex())
            else:
                kids.append(str(k))
        return {"t": "branch", "d": int(rec["d"]), "bm": int(rec["bm"]),
                "kids": kids}
    raise PageError(f"unknown record type: {rec.get('t')!r}")


def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def page_id(rec: dict) -> str:
    return smt.record_hash(rec).hex()


def digest_dir(root: str) -> str:
    h = hashlib.sha256()
    for dirpath, _dirs, files in sorted(os.walk(root)):
        for fn in sorted(files):
            if not fn.endswith(".pg"):
                continue
            with open(os.path.join(dirpath, fn), "rb") as f:
                h.update(fn.encode())
                h.update(hashlib.sha256(f.read()).digest())
    return h.hexdigest()
