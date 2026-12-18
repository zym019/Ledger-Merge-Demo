
import base64
import hashlib
import hmac
import json
import os as _os
import struct
import threading
import functools

import bls_multisig
import smt
from model import (chain_elem, elem_of_bytes, u64_elem, slot_hex,
                   Transaction, block_header_hash_hex, canonical, fq_hex, fq_str,
                   fq_to_hex, blake3_hash, mark_digest, y_block_digest)
import tee_verify as _tv
import state_commit as _SC
from zkcore.hashing import HASH_BYTES
HASH_HEX_LEN = HASH_BYTES * 2
ZERO_HEX = "00" * HASH_BYTES


class TeeError(Exception):
    pass


class TeeStateGap(TeeError):
    pass


SEAL_SCHEME = "insecure-xor-public-measurement"


def seal_is_hardware_backed() -> bool:
    return False


def seal_scheme_note() -> str:
    return ("sealing = simulated (plaintext XOR sha256(public measurement)): "
            "mechanism only; the host can recover member keys. Use Gramine sealed files in production")


def _keystream(measurement: bytes, n: int) -> bytes:
    out = b""
    c = 0
    while len(out) < n:
        out += hashlib.sha256(measurement + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:n]


def seal_share(share_hex: str, measurement: bytes) -> bytes:
    b = bytes.fromhex(share_hex)
    ks = _keystream(measurement, len(b))
    return bytes(x ^ y for x, y in zip(b, ks))


def unseal_share(sealed: bytes, measurement: bytes) -> str:
    ks = _keystream(measurement, len(sealed))
    return bytes(x ^ y for x, y in zip(sealed, ks)).hex()


_STATE_MAGIC = b"PDSTATE1"
_TAG_LEN = 32


def _state_key(measurement: bytes) -> bytes:
    return hashlib.sha256(b"pocdemo-state-v1|" + bytes(measurement)).digest()


def seal_state(payload: bytes, measurement: bytes) -> bytes:
    key = _state_key(measurement)
    ct = bytes(x ^ y for x, y in zip(payload, _keystream(key, len(payload))))
    tag = hmac.new(key, _STATE_MAGIC + ct, hashlib.sha256).digest()
    return _STATE_MAGIC + tag + ct


def unseal_state(blob: bytes, measurement: bytes) -> bytes:
    if not blob or not bytes(blob).startswith(_STATE_MAGIC):
        raise TeeError("invalid sealed-state format (ciphertext replaced or truncated)")
    body = bytes(blob)[len(_STATE_MAGIC):]
    if len(body) < _TAG_LEN:
        raise TeeError("sealed state too short (ciphertext truncated)")
    tag, ct = body[:_TAG_LEN], body[_TAG_LEN:]
    key = _state_key(measurement)
    if not hmac.compare_digest(
            tag, hmac.new(key, _STATE_MAGIC + ct, hashlib.sha256).digest()):
        raise TeeError("sealed-state check failed (ciphertext tampered with, or the enclave measurement changed)")
    return bytes(x ^ y for x, y in zip(ct, _keystream(key, len(ct))))


def apply_delta(ledger: dict, delta: dict) -> dict:
    u = dict(ledger.get("utxos") or {})
    for k in delta.get("udel") or ():
        u.pop(k, None)
    u.update(delta.get("uadd") or {})
    xs = set(ledger.get("xout_seen") or ())
    xs |= set(delta.get("xout_add") or ())
    def _xp(x):
        return tuple(x) if isinstance(x, (list, tuple)) else (x, "")

    xi = {_xp(x) for x in (ledger.get("xin_seen") or ())}
    xi |= {_xp(x) for x in (delta.get("xin_add") or ())}
    aa = set(ledger.get("used_auths") or ())
    aa |= set(delta.get("auth_add") or ())
    return {"utxos": u, "xout_seen": sorted(xs),
            "xin_seen": sorted([str(k), str(sc)] for k, sc in xi),
            "balance": int(delta.get("balance", ledger.get("balance", 0))),
            "used_auths": sorted(aa)}


def _serialized(fn):
    @functools.wraps(fn)
    def _wrap(self, *a, **kw):
        with self._lock:
            return fn(self, *a, **kw)
    return _wrap


def _prof_enabled() -> bool:
    return (_os.environ.get("POC_TEE_PROFILE") or "").strip().lower() not in ("", "0", "false", "no")


def _prof(tag, t0):
    if _prof_enabled():
        import sys as _s, time as _t
        print(f"[profile] {tag} {(_t.perf_counter() - t0) * 1000:.0f}ms", file=_s.stderr, flush=True)


class StateStore:

    def __init__(self, root: str):
        self.root = root
        self._lock = threading.Lock()
        try:
            _os.makedirs(root, exist_ok=True)
        except OSError:
            pass

    def snapshot_path(self, member: str, chain: str) -> str:
        return _os.path.join(self.root, f"state_{member}_{chain}.sealed")

    def wal_path(self, member: str, chain: str) -> str:
        return _os.path.join(self.root, f"state_{member}_{chain}.wal")

    @_serialized
    def append_delta(self, member: str, chain: str, blob: bytes) -> None:
        p = self.wal_path(member, chain)
        with open(p, "ab") as f:
            f.write(struct.pack(">I", len(blob)))
            f.write(blob)
            f.flush()
            _os.fsync(f.fileno())

    @_serialized
    def commit_snapshot(self, member: str, chain: str, blob: bytes,
                        drop_wal: bool = True) -> None:
        p = self.snapshot_path(member, chain)
        tmp = p + ".tmp"
        with open(tmp, "wb") as f:
            f.write(blob)
            f.flush()
            _os.fsync(f.fileno())
        _os.replace(tmp, p)
        if drop_wal:
            try:
                _wp = self.wal_path(member, chain)
                _os.replace(_wp, _wp + ".old")
                _os.remove(_wp + ".old")
            except OSError:
                pass

    @_serialized
    def load(self, member: str, chain: str):
        snap = None
        p = self.snapshot_path(member, chain)
        if _os.path.exists(p):
            with open(p, "rb") as f:
                snap = f.read()
        deltas = []
        wp = self.wal_path(member, chain)
        if _os.path.exists(wp):
            with open(wp, "rb") as f:
                while True:
                    head = f.read(4)
                    if len(head) < 4:
                        break
                    n = struct.unpack(">I", head)[0]
                    body = f.read(n)
                    if len(body) < n:
                        break
                    deltas.append(body)
        return snap, deltas

    def legacy_files(self, member: str) -> list:
        out = []
        for suf in (".sealed", ".wal"):
            p = _os.path.join(self.root, f"state_{member}{suf}")
            if _os.path.exists(p):
                out.append(p)
        return out

    def clear(self, member: str, chain: str) -> None:
        for p in (self.snapshot_path(member, chain), self.wal_path(member, chain)):
            try:
                _os.remove(p)
            except OSError:
                pass


class ChunkAssembler:

    def __init__(self, max_bytes: int):
        self.max_bytes = int(max_bytes)
        self._buf = {}
        self._total = {}

    def reset(self, chain: str) -> None:
        self._buf.pop(chain, None)
        self._total.pop(chain, None)

    def received(self, chain: str) -> int:
        return len(self._buf.get(chain) or b"")

    def push(self, chain: str, offset, chunk_b64, total) -> tuple:
        try:
            off = int(offset)
            tot = int(total or 0)
        except (TypeError, ValueError):
            self.reset(chain)
            return ("error", 0, "invalid chunk offset/total (buffer discarded)")
        buf = self._buf.setdefault(chain, bytearray())
        if off != len(buf):
            self.reset(chain)
            return ("error", 0,
                    f"chunk offset is not contiguous: expected {len(buf)}, got {off}"
                    " (buffer discarded, restart the push from the beginning)")
        try:
            buf += base64.b64decode(chunk_b64)
        except Exception as e:
            self.reset(chain)
            return ("error", 0, f"chunk is not valid base64: {type(e).__name__}: {e}")
        if len(buf) > self.max_bytes:
            self.reset(chain)
            return ("error", 0,
                    f"snapshot exceeds the limit of {self.max_bytes} bytes (buffer discarded)")
        if tot and len(buf) > tot:
            self.reset(chain)
            return ("error", 0,
                    f"chunk total out of range: received {len(buf)} > total {tot} (buffer discarded)")
        if not tot or len(buf) < tot:
            return ("continue", len(buf), "")
        blob = bytes(buf)
        self.reset(chain)
        return ("complete", len(blob), blob)


def pk_hex(v) -> str:
    if not v:
        return ""
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    s = str(v).strip().lower()
    return s[2:] if s.startswith("0x") else s


def _drop_pub_ins(bd: dict) -> dict:
    for _k in ("pub_ins", "pi"):
        if isinstance(bd, dict) and _k in bd:
            bd = dict(bd)
            bd.pop(_k, None)
    return bd


def enclave_config(member: str, t: int, members: list, y_pubkey=None) -> dict:
    return {"enclave": "gramine-demo", "member": member,
            "t": int(t), "members": list(members),
            "y_pubkey": pk_hex(y_pubkey)}


def mrenclave(cfg: dict) -> bytes:
    return hashlib.sha256(canonical(cfg)).digest()


def identifier_of(member: str, measurement: bytes) -> str:
    return hashlib.sha256(b"gramine-id|" + member.encode()
                          + b"|" + measurement).hexdigest()


def expected_identifiers(members: list, t: int, y_pubkey=None) -> dict:
    out = {}
    for m in members:
        meas = mrenclave(enclave_config(m, t, members, y_pubkey))
        out[m] = identifier_of(m, meas)
    return out



class SgxEnclave:

    def __init__(self, member: str, key_hex: str,
                 t: int, members: list, y_chain_id: str = "y",
                 y_pubkey: bytes = None, y_headers_provider=None, log=None,
                 paged: bool = False):
        self.member = member
        self.y_pubkey = y_pubkey
        self.config = enclave_config(member, t, members, y_pubkey)
        self.measurement = mrenclave(self.config)
        self.identifier = identifier_of(member, self.measurement)
        self._sealed = seal_share(key_hex, self.measurement)
        self._share = None
        self.y_chain_id = y_chain_id
        self.y_pubkey = y_pubkey
        self.y_headers_provider = y_headers_provider
        self.log = log or (lambda *a: None)
        self._ledger = {}
        self.paged = bool(paged)
        self.paged_external = (_os.environ.get("POC_PAGED_EXTERNAL") or "0") == "1"
        self._pages_dir = _os.environ.get("POC_PAGES_DIR") or "/pages"
        self._ps = {}
        self._roots = {}
        self._pages = {}
        self._cursor = {}
        self._cursor_h = {}
        self._cursor_ts = {}
        self._cache = {}
        self._ytree = {}
        self._ycursor = -1
        self._wal = {}
        self._snap_due = {}
        self._seen = {}
        self._sc = {}
        self._sd = {}
        self._ysegs = {}

    def verified_hash(self, chain_id: str):
        return self._cursor.get(chain_id)

    def x_height(self, chain_id: str):
        return self._cursor_h.get(chain_id)

    def y_hash(self):
        if self._ycursor is None or int(self._ycursor) < 0:
            return None
        self.heal_ycursor()
        return self._ytree.get(int(self._ycursor))

    def state_commit(self, chain_id: str):
        return self._sc.get(chain_id)

    def state_root(self, chain_id: str):
        return self._roots.get(chain_id) if self.paged else None

    def state_digest(self, chain_id: str):
        return self._sd.get(chain_id)

    def sd_scheme(self) -> str:
        return _SC.SD_SCHEME_PAGED if self.paged else _SC.SD_SCHEME

    def verified_count(self, chain_id: str) -> int:
        return len(self._cache.get(chain_id) or {})

    def heal_ycursor(self) -> int:
        cur = int(self._ycursor)
        if cur < 0:
            return 0
        h = 0
        while h <= cur and h in self._ytree:
            h += 1
        new = h - 1
        if new < cur:
            import sys as _sys
            _gaps = list(range(new + 1, cur + 1))
            print(f"[enclave] y-prefix inconsistent: cursor h{cur} but its leaf is missing "
                  f"(first gap h{new + 1}; cursor truncated to h{new}; x must refill from h{new + 1}; "
                  f"gaps={_gaps[:8]}{'...' if len(_gaps) > 8 else ''})",
                  file=_sys.stderr, flush=True)
            self._ycursor = new
        return cur - new

    def ychain_height(self) -> int:
        self.heal_ycursor()
        return int(self._ycursor)

    def _check_yseg(self, hdr: dict, sig_hex: str) -> str:
        if not self.y_pubkey:
            raise TeeError("the enclave has no y.addr configured, cannot verify the y chain segment (it is already in the metrics)")
        _pk = (self.y_pubkey.hex()
               if isinstance(self.y_pubkey, (bytes, bytearray))
               else str(self.y_pubkey))
        try:
            _msg = y_block_digest({"chain_id": str(hdr["chain_id"]),
                                   "height": int(hdr["height"]),
                                   "prev": str(hdr["prev"]),
                                   "root_y": str(hdr["root_y"]),
                                   "ts": int(hdr["ts"])})
            _ok = _tv._ecdsa_verify(bytes.fromhex(_pk), _msg,
                                    bytes.fromhex(str(sig_hex)))
        except Exception as e:
            raise TeeError(f"y chain segment h{hdr.get('height')} signature check raised: {e}")
        if not _ok:
            raise TeeError(f"invalid y signature on y chain segment h{hdr.get('height')}"
                           " (not a header y ever produced)")
        return fq_to_hex(blake3_hash([
            chain_elem(str(hdr["chain_id"])), u64_elem(hdr["height"]),
            slot_hex(str(hdr["prev"])), slot_hex(str(hdr["root_y"])),
            u64_elem(hdr["ts"])]))

    def _apply_y_chain(self, seg) -> None:
        if not seg:
            return [], dict(self._ytree), int(self._ycursor), []
        if not self.y_pubkey:
            raise TeeError("the enclave has no y.addr configured, cannot verify the y chain segment (it is already in the metrics)")
        _pk = (self.y_pubkey.hex() if isinstance(self.y_pubkey, (bytes, bytearray))
               else str(self.y_pubkey))
        self.heal_ycursor()
        _tree = dict(self._ytree)
        _cur = int(self._ycursor)
        _expect = _cur + 1
        _added = []
        _segs = []
        for it in seg:
            try:
                _h = int(it[0]); _hdr = dict(it[1]); _sig = str(it[2])
            except Exception:
                raise TeeError(
                    f"invalid y chain segment entry (expected [height, header, sig]): {it!r}")
            if _h != _expect:
                raise TeeError(
                    f"y chain segment is not contiguous: expected h{_expect}, got h{_h}"
                    f" (the enclave has confirmed up to h{self._ycursor}; x must backfill contiguously from the next block)")
            for _k in ("chain_id", "height", "prev", "root_y", "ts"):
                if _k not in _hdr:
                    raise TeeError(f"y chain segment h{_h} is missing field {_k}")
            if int(_hdr["height"]) != _h:
                raise TeeError(
                    f"y chain segment h{_h} has an inconsistent header.height={_hdr['height']}")
            _prev = str(_hdr.get("prev") or "").lower()
            if _h == 0:
                if _prev != ZERO_HEX:
                    raise TeeError(f"prev of y chain segment h0 must be all zeros (got len={len(_prev)} want len={len(ZERO_HEX)}: {_prev[:16]}...)")
            else:
                _want_prev = _tree.get(_h - 1)
                if _want_prev is None:
                    raise TeeError(
                        f"cannot verify prev of y chain segment h{_h}: no local record for h{_h - 1}")
                if _prev != str(_want_prev).lower():
                    raise TeeError(
                        f"y chain segment prev is not contiguous: h{_h}.prev {_prev[:16]}... != "
                        f"confirmed hash of h{_h - 1} {str(_want_prev)[:16]}...")
            _leaf = self._check_yseg(_hdr, _sig)
            _old = _tree.get(_h)
            if _old is not None and str(_old).lower() != _leaf.lower():
                raise TeeError(
                    f"y chain segment h{_h} conflicts with the recorded header"
                    f" ({str(_old)[:16]}... != {_leaf[:16]}...) -- y rollback/fork")
            _tree[_h] = _leaf
            _cur = _h
            _added.append([_h, _leaf])
            _segs.append([_h, _hdr, _sig])
            _expect += 1
        return _added, _tree, _cur, _segs

    def export_snapshot(self, chain_id: str) -> bytes:
        last = None
        for h, ent in (self._cache.get(chain_id) or {}).items():
            if h == self._cursor.get(chain_id):
                last = dict(ent, block_hash=h)
                break
        if self.paged:
            _p3 = json.dumps({"v": 3, "chain": chain_id,
                              "sd_scheme": _SC.SD_SCHEME_PAGED,
                              "cursor": self._cursor.get(chain_id),
                              "cursor_height": self._cursor_h.get(chain_id),
                              "cursor_ts": self._cursor_ts.get(chain_id),
                              "root": (self._roots.get(chain_id) or ZERO_HEX),
                              "pages": self._pages.get(chain_id) or {},
                              "state_commit": self._sc.get(chain_id),
                              "state_digest": (self._roots.get(chain_id)
                                               or ZERO_HEX),
                              "ychain_cursor": int(self._ycursor),
                              "yheads": {str(k): v for k, v in self._ytree.items()},
                              "ysegs": [self._ysegs[h] for h in sorted(self._ysegs)],
                              "last": last},
                             ensure_ascii=False, sort_keys=True).encode()
            self._snap_due[chain_id] = 0
            return seal_state(_p3, self.measurement)
        payload = json.dumps({"v": 2, "chain": chain_id,
                              "sd_scheme": _SC.SD_SCHEME,
                              "cursor": self._cursor.get(chain_id),
                              "cursor_height": self._cursor_h.get(chain_id),
                              "cursor_ts": self._cursor_ts.get(chain_id),
                              "ledger": self._ledger.get(chain_id) or {},
                              "state_commit": self._sc.get(chain_id),
                              "state_digest": _SC.ledger_digest(
                                  chain_id, self._ledger.get(chain_id) or {}),
                              "ychain_cursor": int(self._ycursor),
                              "yheads": {str(k): v for k, v in self._ytree.items()},
                              "ysegs": [self._ysegs[h] for h in sorted(self._ysegs)],
                              "last": last},
                             ensure_ascii=False, sort_keys=True).encode()
        self._snap_due[chain_id] = 0
        return seal_state(payload, self.measurement)

    def import_snapshot(self, blob: bytes, expect_chain: str = None) -> str:
        obj = json.loads(unseal_state(blob, self.measurement).decode())
        _v = int(obj.get("v", 0))
        if _v not in (1, 2, 3):
            raise TeeError(f"unsupported sealed snapshot version: {obj.get('v')!r}")
        cid = obj.get("chain")
        if not cid:
            raise TeeError("sealed snapshot is missing the chain field")
        if expect_chain is not None and str(cid) != str(expect_chain):
            raise TeeError(f"snapshot chain id {cid!r} != requested {expect_chain!r}"
                           " (another chain's state cannot be loaded here; no in-memory state was touched)")
        _ok_sch, _why_sch = _SC.check_scheme(
            obj, _SC.SD_SCHEME_PAGED if self.paged else _SC.SD_SCHEME)
        if not _ok_sch:
            raise TeeStateGap(f"sealed snapshot: {_why_sch}")
        if _v == 3:
            if not self.paged:
                raise TeeStateGap("the snapshot is paged (v3) but this enclave does not enable paged")
            _root = str(obj.get("root") or "").lower()
            if not _SC.is_commit_hex(_root):
                raise TeeStateGap(f"invalid root in the paged snapshot: {_root[:16]}...")
            _pages = obj.get("pages") or {}
            if (_os.environ.get("POC_PAGED_EXTERNAL") or "0") == "1":
                _pages = {}
            for _h, _rec in _pages.items():
                try:
                    if smt.record_hash(_rec).hex() != str(_h).lower():
                        raise TeeStateGap(f"page {str(_h)[:16]}... content does not match its name")
                except Exception as e:
                    raise TeeStateGap(f"page {str(_h)[:16]}... has an invalid structure: {e}")
            self._roots[cid] = _root
            self._pages[cid] = dict(_pages)
            self._sc[cid] = (str(obj.get("state_commit")).lower()
                             if obj.get("state_commit") else None)
            self._cursor[cid] = obj.get("cursor")
            self._cursor_h[cid] = obj.get("cursor_height")
            self._cursor_ts[cid] = obj.get("cursor_ts")
            return cid
        _snap_cur = str(obj.get("cursor") or "").lower() or None
        _cur_now = str(self._cursor.get(cid) or "").lower() or None
        if _cur_now and _snap_cur != _cur_now:
            raise TeeStateGap(
                f"sealed snapshot cursor {str(_snap_cur)[:16]}... != current cursor "
                f"{str(_cur_now)[:16]}... (refusing to roll back or fork to an older state)")
        _led = obj.get("ledger") or {}
        _sd_rec = obj.get("state_digest")
        _sc_rec = obj.get("state_commit")
        if _v < 2 or not _sd_rec or not _sc_rec:
            raise TeeStateGap(
                "the sealed snapshot uses the old format (no state commitment) => cannot confirm the ledger was not swapped,"
                "replay from genesis (the host only needs to delete state_*.sealed)")
        _sd_now = _SC.ledger_digest(cid, _led)
        if str(_sd_now).lower() != str(_sd_rec).lower():
            raise TeeError(
                f"sealed snapshot ledger digest mismatch: recomputed {_sd_now[:16]}... != recorded "
                f"{str(_sd_rec)[:16]}... (the ledger was modified, or it does not match the cursor)")
        if not _SC.is_commit_hex(_sc_rec):
            raise TeeError(f"invalid state_commit in the sealed snapshot: {_sc_rec!r}")
        _segs = obj.get("ysegs") or []
        _leafmap = dict(obj.get("yheads") or {})
        if _segs:
            for it in _segs:
                try:
                    _h, _hdr, _sig = int(it[0]), dict(it[1]), str(it[2])
                except Exception:
                    raise TeeError(f"invalid y segment in the snapshot: {str(it)[:80]}")
                if int(_hdr.get("height", -1)) != _h:
                    raise TeeError(f"snapshot y segment h{_h} has an inconsistent header.height")
                _leaf = self._check_yseg(_hdr, _sig)
                _leafmap[str(_h)] = _leaf
                if len(self._ytree) < 100000:
                    pass
        elif _leafmap:
            raise TeeStateGap(
                "the sealed snapshot carries only y header leaves, not the y signatures => cannot verify,"
                "loading refused (replay from genesis to rebuild the y prefix)")
        self._ledger[cid] = _led
        self._sc[cid] = str(_sc_rec).lower()
        self._sd[cid] = str(_sd_rec).lower()
        self._cursor[cid] = obj.get("cursor")
        _ch = obj.get("cursor_height")
        if isinstance(_ch, int) and _ch >= 0:
            self._cursor_h[cid] = _ch
        _cts = obj.get("cursor_ts")
        if isinstance(_cts, int) and _cts >= 0:
            self._cursor_ts[cid] = _cts
        self._seen[cid] = {str(obj.get("cursor") or "").lower()} - {""}
        for _k, _v2 in _leafmap.items():
            _kk, _vv = int(_k), str(_v2)
            _old = self._ytree.get(_kk)
            if _old is None:
                self._ytree[_kk] = _vv
            elif str(_old).lower() != _vv.lower():
                raise TeeError(
                    f"sealed snapshot y header conflicts with the in-memory record (h{_kk}: "
                    f"{str(_old)[:16]}... != {_vv[:16]}...) -- y rollback/fork")
        for _it in _segs:
            self._ysegs[int(_it[0])] = [int(_it[0]), dict(_it[1]), str(_it[2])]
        _yc = int(obj.get("ychain_cursor", -1))
        if _yc > int(self._ycursor):
            self._ycursor = _yc
        if self._ytree:
            self._ycursor = max(self._ycursor, max(self._ytree))
        last = obj.get("last")
        if last and last.get("block_hash"):
            self._cache.setdefault(cid, {})[last["block_hash"]] = dict(last)
        return cid

    def import_delta(self, blob: bytes) -> str:
        obj = json.loads(unseal_state(blob, self.measurement).decode())
        cid = obj.get("chain")
        if not cid:
            raise TeeError("sealed delta is missing the chain field")
        _ok_sch, _why_sch = _SC.check_scheme(
            obj, _SC.SD_SCHEME_PAGED if self.paged else _SC.SD_SCHEME)
        if not _ok_sch:
            raise TeeStateGap(f"sealed delta: {_why_sch}")
        cur = self._cursor.get(cid)
        bh = str(obj.get("block_hash") or "").lower() or None
        if bh and bh in self._seen.get(cid, ()):
            return cid
        prev = str(obj.get("prev") or "").lower()
        if not prev:
            raise TeeStateGap("sealed delta is missing prev (old format, cannot verify ordering)")
        if cur is None:
            if prev != ZERO_HEX:
                raise TeeStateGap("the first WAL entry is not the genesis block (prev is not all zeros)")
        elif prev != cur:
            raise TeeStateGap(f"recorded prev {prev[:16]}... != current cursor "
                              f"{cur[:16]}... (stale record / gap in the middle)")
        _delta_d = obj.get("delta") or {}
        if self.paged:
            _pled = self._paged_ledger(cid)
            for _k in _delta_d.get("udel") or ():
                _pled.pop_utxo(_k)
            for _k, _rec in (_delta_d.get("uadd") or {}).items():
                _pled.put_utxo(_k, _rec)
            for _k in _delta_d.get("xout_add") or ():
                _pled.add_xout(_k)
            for _it in _delta_d.get("xin_add") or ():
                if isinstance(_it, (list, tuple)) and len(_it) >= 2:
                    _pled.add_xin(_it[0], _it[1])
            for _a in _delta_d.get("auth_add") or ():
                _pled.add_auth(_a)
            if "balance" in _delta_d:
                _pled.set_balance(int(_delta_d["balance"]))
            _sd_now = _pled.state_root()
        else:
            _newled = apply_delta(self._ledger.get(cid) or {}, _delta_d)
            _sd_now = _SC.ledger_digest(cid, _newled)
        _sd_rec = obj.get("sd")
        _sc_rec = obj.get("sc")
        _sc_prev_rec = obj.get("sc_prev")
        if not (_sd_rec and _sc_rec and _sc_prev_rec) or not bh:
            raise TeeStateGap(
                "the WAL delta lacks the state commitment / block hash (old format) => cannot verify ledger continuity,"
                "replay from genesis (the host only needs to delete state_*.wal)")
        if str(_sd_now).lower() != str(_sd_rec).lower():
            raise TeeStateGap(
                f"WAL delta does not match the ledger: after replay sd {_sd_now[:16]}... != recorded "
                f"{str(_sd_rec)[:16]}... (the delta was modified, or it does not match the history)")
        _sc_was = self._sc.get(cid) or _SC.genesis_commit(cid)
        if str(_sc_prev_rec).lower() != str(_sc_was).lower():
            raise TeeStateGap(
                f"WAL sc_prev {str(_sc_prev_rec)[:16]}... != current commitment "
                f"{str(_sc_was)[:16]}... (gap in the middle / ledger swapped)")
        if _SC.step(_sc_prev_rec, bh, _sd_rec) != str(_sc_rec).lower():
            raise TeeStateGap(
                f"WAL sc is not consistent with (sc_prev, block_hash, sd) => the delta was modified")
        if self.paged:
            self._roots[cid] = str(_sd_now).lower()
            if (_os.environ.get("POC_PAGED_EXTERNAL") or "0") != "1":
                self._pages.setdefault(cid, {}).update(_pled.dirty_nodes())
        else:
            self._ledger[cid] = _newled
        self._sc[cid] = str(_sc_rec).lower()
        self._sd[cid] = str(_sd_rec).lower()
        _segs = obj.get("ysegs_add")
        if _segs:
            for it in _segs:
                try:
                    _h, _hdr, _sig = int(it[0]), dict(it[1]), str(it[2])
                except Exception:
                    raise TeeStateGap(f"invalid y segment in the WAL: {str(it)[:80]}")
                if int(_hdr.get("height", -1)) != _h:
                    raise TeeStateGap(f"WAL y segment h{_h} has an inconsistent header.height")
                _leaf = self._check_yseg(_hdr, _sig)
                _old = self._ytree.get(_h)
                if _old is None:
                    self._ytree[_h] = _leaf
                    self._ysegs[_h] = [_h, _hdr, _sig]
                elif str(_old).lower() != _leaf.lower():
                    raise TeeStateGap(
                        f"WAL y header conflicts with the in-memory record (h{_h}: "
                        f"{str(_old)[:16]}... != {_leaf[:16]}...) -- y rollback/fork")
        elif obj.get("yheads_add"):
            raise TeeStateGap(
                "the WAL y header has only the leaf hash (old format) and cannot be verified => replay refused"
                "(replay from genesis to rebuild the y prefix)")
        _yc = int(obj.get("ycursor", -1))
        if _yc > int(self._ycursor):
            self._ycursor = _yc
        if bh:
            self._cursor[cid] = bh
            _rs = obj.get("resp")
            if isinstance(_rs, dict) and \
                    str(_rs.get("block_hash") or "").lower() == bh:
                _cc = self._cache.setdefault(cid, {})
                _cc[bh] = dict(_rs)
                while len(_cc) > 64:
                    _cc.pop(next(iter(_cc)))
            _oh = obj.get("height")
            if isinstance(_oh, int) and _oh >= 0:
                self._cursor_h[cid] = _oh
            _ots = obj.get("ts")
            if isinstance(_ots, int) and _ots >= 0:
                self._cursor_ts[cid] = _ots
            elif cid not in self._cursor_h:
                self.log(f"[{self.member}] ⚠ this member has no height cursor yet (old WAL format) => "
                         f"point 0b checks prev only for now, not height (restored after the next signature)")
            _sn = self._seen.setdefault(cid, set())
            _sn.add(bh)
            if len(_sn) > 4096:
                for _old in list(_sn)[:len(_sn) - 4096]:
                    _sn.discard(_old)
        return cid

    def reset_state(self, chain_id: str = None) -> None:
        if chain_id is None:
            self._ledger.clear(); self._cursor.clear()
            self._cursor_h.clear(); self._cursor_ts.clear()
            self._cache.clear(); self._wal.clear(); self._snap_due.clear()
            self._seen.clear(); self._ytree.clear(); self._ycursor = -1
            self._sc.clear(); self._sd.clear(); self._ysegs.clear()
            return
        for d in (self._ledger, self._cursor, self._cursor_h, self._cursor_ts,
                  self._cache,
                  self._wal, self._snap_due, self._seen):
            d.pop(chain_id, None)

    def load_deltas(self, blobs) -> tuple:
        n = 0
        for b in blobs:
            try:
                self.import_delta(b)
                n += 1
            except TeeStateGap as e:
                return n, str(e)
        return n, None

    def take_deltas(self, chain_id: str) -> list:
        return list(self._wal.pop(chain_id, []) or [])

    def snapshot_due(self, chain_id: str, every: int = 100) -> bool:
        return int(self._snap_due.get(chain_id, 0)) >= every

    def sealed_blob(self) -> bytes:
        return bytes(self._sealed)

    @classmethod
    def from_sealed(cls, member: str, sealed: bytes,
                    t: int, members: list, **kw) -> "SgxEnclave":
        self = cls.__new__(cls)
        self.member = member
        self.y_pubkey = kw.get("y_pubkey")
        self.config = enclave_config(member, t, members, self.y_pubkey)
        self.measurement = mrenclave(self.config)
        self.identifier = identifier_of(member, self.measurement)
        self._sealed = bytes(sealed)
        self._share = None
        self.y_chain_id = kw.get("y_chain_id", "y")
        self.y_headers_provider = kw.get("y_headers_provider")
        self.log = kw.get("log") or (lambda *a: None)
        self._ledger = {}
        self.paged = bool(kw.get("paged") or False)
        self.paged_external = (_os.environ.get("POC_PAGED_EXTERNAL") or "0") == "1"
        self._pages_dir = _os.environ.get("POC_PAGES_DIR") or "/pages"
        self._ps = {}
        self._roots = {}
        self._pages = {}
        self._cursor = {}
        self._cursor_h = {}
        self._cursor_ts = {}
        self._cache = {}
        self._ytree = {}
        self._ycursor = -1
        self._wal = {}
        self._snap_due = {}
        self._seen = {}
        self._sc = {}
        self._sd = {}
        self._ysegs = {}
        return self

    def _unseal(self) -> int:
        return int(unseal_share(self._sealed, self.measurement), 16)


    def _paged_store(self, chain_id: str):
        from pagestore import PageStore
        _ps = self.__dict__.setdefault("_ps", {})
        ps = _ps.get(chain_id)
        if ps is None:
            _dir = _os.environ.get("POC_PAGES_DIR") or "/pages"
            ps = PageStore(_os.path.join(_dir, chain_id),
                           lambda b: seal_state(b, self.measurement),
                           lambda b: unseal_state(b, self.measurement),
                           height=int(self._cursor_h.get(chain_id) or 0))
            _ps[chain_id] = ps
        return ps

    def _paged_ledger(self, chain_id: str):
        from vstate import LedgerUnavailable, PagedLedger
        root = self._roots.get(chain_id) or (ZERO_HEX)
        mem = self._pages.setdefault(chain_id, {})
        if (_os.environ.get("POC_PAGED_EXTERNAL") or "0") != "1":
            return PagedLedger(root, get_node=mem.get)

        _psm = self._paged_store(chain_id)
        _psm.height = 1 << 62
        _hot_max = int(_os.environ.get("POC_PAGES_HOT_MAX") or 1500)

        def _get(h):
            rec = mem.get(h)
            if rec is not None:
                return rec
            try:
                rec = self._paged_store(chain_id).get_node(h)
            except Exception as e:
                raise LedgerUnavailable(
                    f"external page missing/untrusted {str(h)[:16]}...: {str(e)[:80]}")
            mem[h] = rec
            if len(mem) > _hot_max:
                for _k in list(mem)[: len(mem) // 2]:
                    mem.pop(_k, None)
            return rec

        return PagedLedger(root, get_node=_get)

    def _paged_accept(self, chain_id: str, led, derived: dict) -> None:
        self._roots[chain_id] = derived["state_root"]
        self._pages.setdefault(chain_id, {}).update(led.dirty_nodes())

    def ecall_verify_and_sign(self, payload: dict) -> dict:
        import time as _time
        _p_in = _time.perf_counter()
        bd = _drop_pub_ins(payload.get("block_data") or {})
        _prof("0b body_parsed", _p_in)
        _cid = bd.get("chain_id")
        import time as _time
        _p_in = _time.perf_counter()
        _prof("0 enter", _p_in)
        _pt = _time.perf_counter()
        if _cid and self.paged:
            _vstate_in = self._paged_ledger(_cid)
        else:
            _vstate_in = self._ledger.setdefault(_cid, {}) if _cid else {}
        _prof("1 vstate_in", _pt); _pt = _time.perf_counter()
        _cache = self._cache.setdefault(_cid, {}) if _cid else {}
        _mark_in = payload.get("mark", bd.get("mark"))
        try:
            _bh_in = block_header_hash_hex(dict(bd["header"]))
        except Exception:
            _bh_in = None
        if _bh_in and _bh_in in _cache:
            _ent = _cache[_bh_in]
            if _mark_in is not None and \
                    str(_mark_in).lower() != str(_ent["mark"]).lower():
                raise TeeError(
                    f"enclave[{self.member}] refused: the mark to sign does not match the signed block"
                    f" (input {_mark_in!r} != signed {_ent['mark']!r})")
            return dict(_ent, cached=True)
        (_y_added, _ytree_new, _ycursor_new,
         _y_segs) = self._apply_y_chain(bd.get("y_chain_new"))
        _prof("2 y_chain", _pt); _pt = _time.perf_counter()
        try:
            txs = []
            for d in (bd.get("txs") or []):
                tx = Transaction.from_json(d)
                tx.is_mint = bool(d.get("is_mint"))
                tx.is_burn = bool(d.get("is_burn"))
                txs.append(tx)
            ok, why, derived = _tv.verify_block(
                bd["chain_id"], bd["header"], txs, bd["state"],
                in_spv=bd.get("in_spv"),
                cci_src_txs=bd.get("cci_src_txs"),
                tree_y=None,
                y_headers=bd.get("y_headers"),
                y_tee=bd.get("y_tee"),
                auth_spv=bd.get("auth_spv"),
                y_pubkey=(self.y_pubkey.hex()
                          if isinstance(self.y_pubkey, (bytes, bytearray))
                          else self.y_pubkey),
                last_verified=self._cursor.get(_cid),
                last_verified_height=self._cursor_h.get(_cid),
                last_ts=self._cursor_ts.get(_cid),
                signed_hashes=list(_cache.keys()),
                vstate=_vstate_in,
                ytree_self=_ytree_new)
        except KeyError as e:
            raise TeeError(f"enclave[{self.member}] refused: block_data is missing field {e}")
        except Exception as e:
            raise TeeError(f"enclave[{self.member}] refused: {type(e).__name__}: {e}")
        _prof("3 verify_block", _pt); _pt = _time.perf_counter()
        if not ok:
            raise TeeError(f"enclave[{self.member}] refused: {why}")
        if _mark_in is not None and \
                str(_mark_in).lower() != str(derived["mark"]).lower():
            raise TeeError(
                f"enclave[{self.member}] refused: the mark to sign does not match the independent recomputation"
                f" (input {_mark_in!r} != recomputed {derived['mark']!r})")
        h = bd["header"]
        msg = mark_digest(h["chain_id"], h["height"], h["prev"], h["txroot"],
                          h.get("ts", 0), derived["mark"])
        _sd = _sc_prev = _sc_new = None
        if _cid:
            _sc_prev = self._sc.get(_cid) or _SC.genesis_commit(_cid)
            if self.paged:
                _sc_new, _sd = _SC.commit_paged(
                    _cid, _sc_prev, derived["block_hash"], derived["state_root"])
            else:
                _sc_new, _sd = _SC.commit(_cid, _sc_prev, derived["block_hash"],
                                          derived["vstate_out"])
        _prof("4 state_commit", _pt); _pt = _time.perf_counter()
        sk = self._unseal()
        partial = bls_multisig.sign(int(sk).to_bytes(32, "big"), msg).hex()
        _prof("5 bls_sign", _pt); _pt = _time.perf_counter()
        if _cid:
            if self.paged:
                self._paged_accept(_cid, _vstate_in, derived)
            else:
                self._ledger[_cid] = derived["vstate_out"]
            self._sc[_cid] = _sc_new
            self._sd[_cid] = _sd
            self._cursor[_cid] = derived["block_hash"]
            self._cursor_h[_cid] = int(h["height"])
            self._cursor_ts[_cid] = int(h["ts"])
        self._ytree = _ytree_new
        self._ycursor = _ycursor_new
        for _yh_k, _yh_v in (derived.get("yheads_new") or ()):
            self._ytree[int(_yh_k)] = _yh_v
        for _s in _y_segs:
            self._ysegs[int(_s[0])] = _s
        _resp = {"member": self.member, "identifier": self.identifier,
                 "partial_sig": partial, "measurement": self.measurement.hex(),
                 "mark": derived["mark"], "v": derived["v"],
                 "balance": derived["balance"],
                 "hash_y": derived["hash_y"], "height_y": derived["height_y"],
                 "msg": msg.hex(),
                 "block_hash": derived["block_hash"],
                 "state_commit": _sc_new, "state_commit_prev": _sc_prev,
                 "state_digest": _sd}
        if self.paged and _cid:
            _resp["state_root"] = self._roots.get(_cid)
            if self.paged_external:
                _resp["pages_dirty"] = _vstate_in.dirty_nodes()
                import base64 as _b64p
                _ht = int((bd.get("header") or {}).get("height") or 0)
                _sp = []
                for _ph, _prec in _resp["pages_dirty"].items():
                    try:
                        _pl = json.dumps({"v": 1, "h": str(_ph).lower(), "ht": _ht,
                                          "node": _prec},
                                         sort_keys=True, separators=(",", ":")).encode()
                        _sp.append({"h": str(_ph).lower(), "ht": _ht,
                                    "blob": _b64p.b64encode(
                                        seal_state(_pl, self.measurement)).decode()})
                    except Exception:
                        pass
                _resp["pages_sealed"] = _sp
        _delta_blob = None
        if _cid:
            _payload = json.dumps({"v": 1, "chain": _cid,
                                   "sd_scheme": (_SC.SD_SCHEME_PAGED
                                                 if self.paged else _SC.SD_SCHEME),
                                   "root": (derived.get("state_root") or ""),
                                   "block_hash": derived["block_hash"],
                                   "height": int(h["height"]),
                                   "ts": int(h["ts"]),
                                   "prev": str(bd["header"].get("prev") or "").lower(),
                                   "delta": derived.get("vstate_delta") or {},
                                   "yheads_add": _y_added,
                                   "ysegs_add": _y_segs,
                                   "sd": _sd, "sc": _sc_new, "sc_prev": _sc_prev,
                                   "ycursor": int(self._ycursor),
                                   "resp": _resp},
                                  ensure_ascii=False, sort_keys=True).encode()
            _delta_blob = seal_state(_payload, self.measurement)
            _q = self._wal.setdefault(_cid, [])
            _q.append(_delta_blob)
            if len(_q) > 128:
                del _q[:-128]
            self._snap_due[_cid] = int(self._snap_due.get(_cid, 0)) + 1
        if _cid and _delta_blob is not None:
            import base64 as _b64
            _resp["state_delta"] = _b64.b64encode(_delta_blob).decode()
        if _cid:
            _cache[derived["block_hash"]] = dict(_resp)
            while len(_cache) > 64:
                _cache.pop(next(iter(_cache)))
            self._cursor[_cid] = derived["block_hash"]
        return _resp
