
from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

import bls_multisig as _MS
from enclave_core import StateStore, TeeError
from model import mark_digest, y_block_digest, fq_to_hex
import state_commit as _SC
from tee_verify import to_plain as _jsonable
from tee_verify import TEEReject


def _hdr_hash(chain_id, height, prev, txroot, ts) -> str:
    from model import block_header_hash_hex as _bhh
    return _bhh({"chain_id": str(chain_id), "height": int(height),
                 "prev": str(prev), "txroot": str(txroot), "ts": int(ts)})


def _yh_height(item) -> int:
    try:
        if isinstance(item, dict):
            return int(item.get("height", -1))
        if isinstance(item, (list, tuple)):
            if len(item) >= 2 and isinstance(item[1], dict):
                return int(item[1].get("height", -1))
            if item:
                return int(item[0])
    except Exception:
        return -1
    return -1


class TEEHttpError(TEEReject):
    pass


def _get(url, timeout=15):
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def _post(url, obj, timeout=300):
    data = json.dumps(obj, ensure_ascii=False).encode()
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


class MultisigTEE:

    def __init__(self, tee_cfg: dict):
        self.endpoints = dict(tee_cfg["endpoints"])
        self.members = [str(m) for m in (tee_cfg.get("members")
                                         or list(self.endpoints))]
        self.t = int(tee_cfg["t"])
        self.pubkeys = dict(tee_cfg.get("bls_pubkeys") or {})
        if not self.pubkeys:
            raise TEEHttpError(
                "the http backend has no member pubkey registry (tee.bls_pubkeys) -- run tee/keygen.py first")
        root = (tee_cfg.get("state_dir") or os.environ.get("POC_TEE_STATE_DIR")
                or os.path.join(os.path.dirname(os.path.dirname(
                    os.path.abspath(__file__))), "data", "tee"))
        self.store = StateStore(root)
        self.state_dir = root
        self.snap_every = int(tee_cfg.get("snapshot_every")
                              or os.environ.get("POC_TEE_SNAPSHOT_EVERY") or 100)
        self.member_timeout = float(tee_cfg.get("member_timeout")
                                    or os.environ.get("POC_TEE_MEMBER_TIMEOUT") or 30)
        self._since_snap = {}
        self._loaded = set()
        self.chunk_limit = int(tee_cfg.get("load_chunk_limit")
                               or os.environ.get("POC_TEE_LOAD_CHUNK_LIMIT")
                               or 4 * 1024 * 1024)
        self.chunk_size = int(tee_cfg.get("load_chunk_size")
                              or os.environ.get("POC_TEE_LOAD_CHUNK")
                              or 1 * 1024 * 1024)
        self.delta_batch = int(tee_cfg.get("load_delta_batch")
                               or os.environ.get("POC_TEE_LOAD_DELTA_BATCH")
                               or 64)

    def _ensure_loaded(self, chain_id: str) -> None:
        key = str(chain_id)
        for m in self.members:
            try:
                cur = _get(self.endpoints[m].rstrip("/")
                           + "/verified?chain=" + key).get("x_hash")
            except Exception:
                continue
            if os.environ.get("POC_TEE_DEBUG_LOAD"):
                _snap, _dl = self.store.load(m, key)
                print(f"[load] m={m} chain={key} member cursor={str(cur)[:12]} "
                      f"store={self.state_dir} snap={len(_snap or b'')}B deltas={len(_dl or [])}")
            if cur:
                self._loaded.add((key, m))
                continue
            snap, deltas = self.store.load(m, key)
            if not snap and not deltas:
                _legacy = self.store.legacy_files(m)
                if _legacy:
                    print(f"[tee_http] ⚠ member {m} has state files in the old layout {_legacy}"
                          f" (this version stores one file per (member,chain) and will not read them) => migrate them first"
                          f"or delete them and replay from genesis", file=sys.stderr, flush=True)
                self._loaded.add((key, m))
                continue
            try:
                _r = self._push_state(m, key, snap, deltas)
                if not _r.get("ok") or (_r.get("loaded") or {}).get("stopped"):
                    print(f"[tee_http] ⚠ member {m} state load did not complete: "
                          f"{_r.get('error') or _r.get('loaded')} (retrying later)",
                          file=sys.stderr, flush=True)
                else:
                    self._loaded.add((key, m))
            except Exception as _e:
                print(f"[tee_http] ⚠ member {m} state load failed: {_e} (retrying later)",
                      file=sys.stderr, flush=True)

    def _push_state(self, member: str, chain: str, snap, deltas) -> dict:
        url = self.endpoints[member].rstrip("/") + "/load_state"
        _raw = (len(snap) if snap else 0) + sum(len(d) for d in deltas)
        if _raw * 4 // 3 <= self.chunk_limit:
            return _post(url, {
                "chain": chain,
                "snapshot": base64.b64encode(snap).decode() if snap else None,
                "deltas": [base64.b64encode(d).decode() for d in deltas]})

        try:
            _post(url, {"chain": chain, "snapshot_reset": True})
        except Exception as _e:
            print(f"[tee_http] ⚠ member {member} reset failed: {_e} (continuing the push)",
                  file=sys.stderr, flush=True)
        _last = None
        _off = 0
        while snap and _off < len(snap):
            _part = snap[_off:_off + self.chunk_size]
            _r = _post(url, {"chain": chain,
                             "snapshot_chunk": base64.b64encode(_part).decode(),
                             "snapshot_offset": _off,
                             "snapshot_total": len(snap)})
            if not _r.get("ok"):
                return _r
            _off += len(_part)
            _last = _r
        _applied, _stop = 0, None
        for _i in range(0, len(deltas), self.delta_batch):
            _r = _post(url, {"chain": chain,
                             "deltas": [base64.b64encode(d).decode()
                                        for d in deltas[_i:_i + self.delta_batch]]})
            if not _r.get("ok"):
                return _r
            _ld = _r.get("loaded") or {}
            _applied += int(_ld.get("deltas") or 0)
            _stop = _ld.get("stopped")
            _last = _r
        if _last is None:
            return {"ok": True, "loaded": {"snapshot": False, "deltas": 0}}
        _out = dict(_last)
        _ld = dict(_out.get("loaded") or {})
        _ld.update({"snapshot": bool(snap), "deltas": _applied, "chunked": True})
        if _stop:
            _ld["stopped"] = _stop
        _out["loaded"] = _ld
        return _out

    def _persist_pages(self, chain_id: str, member: str, pages: dict) -> None:
        if not pages:
            return
        root = os.path.join(os.path.dirname(self.state_dir), "pages",
                            str(member), str(chain_id))
        ok = 0
        for h, blob_b64 in pages.items():
            try:
                hh = str(h).lower()
                d = os.path.join(root, hh[:2])
                os.makedirs(d, exist_ok=True)
                p = os.path.join(d, hh + ".pg")
                tmp = p + ".tmp"
                with open(tmp, "wb") as f:
                    f.write(base64.b64decode(blob_b64))
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, p)
                ok += 1
            except Exception as _e:
                print(f"[tee_http] ⚠ failed to persist page {str(h)[:16]}...: {_e}",
                      file=sys.stderr, flush=True)
        if ok:
            try:
                fd = os.open(root, os.O_RDONLY)
                os.fsync(fd)
                os.close(fd)
            except OSError:
                pass

    def _persist(self, chain_id: str, deltas: dict) -> None:
        failed = []
        for m, blob_b64 in deltas.items():
            try:
                self.store.append_delta(m, chain_id, base64.b64decode(blob_b64))
            except Exception as _e:
                failed.append(f"{m}: {type(_e).__name__}: {_e}")
                continue
            n = int(self._since_snap.get(m, 0)) + 1
            self._since_snap[m] = n
            if n < self.snap_every:
                continue
            try:
                r = _get(self.endpoints[m].rstrip("/")
                         + "/state_snapshot?chain=" + str(chain_id))
                if r.get("ok") and r.get("snapshot"):
                    self.store.commit_snapshot(
                        m, chain_id, base64.b64decode(r["snapshot"]))
                    self._since_snap[m] = 0
                else:
                    print(f"[tee_http] ⚠ member {m} snapshot export did not succeed: {r.get('error')}",
                          file=sys.stderr, flush=True)
            except Exception as _e:
                print(f"[tee_http] ⚠ member {m} snapshot export failed: {_e}"
                      f" (WAL kept, will retry)", file=sys.stderr, flush=True)
        if failed:
            raise TEEHttpError("failed to persist the state delta (signatures are out, retry required): "
                               + "; ".join(failed))

    @staticmethod
    def _member_index(member: str) -> int:
        digits = "".join(ch for ch in member if ch.isdigit())
        return int(digits) if digits else 0

    def verified(self, chain_id: str) -> dict:
        out = {}
        for m in self.members:
            try:
                out[m] = _get(self.endpoints[m].rstrip("/")
                              + "/verified?chain=" + str(chain_id)).get("x_hash")
            except Exception:
                out[m] = None
        return out

    def ychain_height(self, chain_id: str):
        hs = []
        for m in self.members:
            try:
                r = _get(self.endpoints[m].rstrip("/")
                         + "/verified?chain=" + str(chain_id))
                hs.append(int(r.get("y_height", r.get("ychain_height", -1))))
            except Exception:
                continue
        return min(hs) if hs else None

    def attest_block(self, chain_id, height, prev, txroot, mark, block_data=None):
        if not block_data:
            raise TEEHttpError(
                "the http backend must provide block_data (the enclave recomputes independently and will not accept a header only)")
        self._ensure_loaded(chain_id)
        body = {"block_data": _jsonable(block_data), "mark": _jsonable(mark)}
        _hdr = (block_data or {}).get("header") or {}
        msg = mark_digest(chain_id, height, prev, txroot, _hdr.get("ts", 0), mark)

        partials = {}
        unreachable = []
        refused = []
        refused_reasons = {}
        _deltas = {}
        _pages = {}
        _scs = {}
        _seg_all = (body.get("block_data") or {}).get("y_chain_new") or []
        if os.environ.get("POC_TEE_DEBUG_SEG"):
            _m = body.get("member") or "?"
            _first = (_seg_all[0].get("hash") if isinstance(_seg_all[0], dict) else _seg_all[0]) if _seg_all else None
            _last = (_seg_all[-1].get("hash") if isinstance(_seg_all[-1], dict) else _seg_all[-1]) if _seg_all else None
            print(f"[attest] m={_m} h={height} seg={len(_seg_all)} first={str(_first)[:10]} last={str(_last)[:10]}")
        for m in self.members:
            url = self.endpoints[m].rstrip("/") + "/sign"
            _b = body
            if _seg_all:
                _cy = self.member_ychain(m, chain_id)
                if _cy is not None:
                    _trim = [h for h in _seg_all if _yh_height(h) > _cy]
                    if os.environ.get("POC_TEE_DEBUG_SEG"):
                        print(f"[trim] m={m} cursor_y={_cy} original={len(_seg_all)} trimmed={len(_trim)}")
                    if len(_trim) != len(_seg_all):
                        _b = dict(body)
                        _bd = dict(body.get("block_data") or {})
                        _bd["y_chain_new"] = _trim
                        _b["block_data"] = _bd
            _t0 = time.monotonic()
            try:
                r = _post(url, _b, timeout=self.member_timeout)
                _dt = time.monotonic() - _t0
                if _dt >= 1.0:
                    print(f"[tee_http] member {m} slow: {_dt:.1f}s "
                          f"(limit {self.member_timeout:.0f}s, h{height})",
                          file=sys.stderr, flush=True)
            except TimeoutError:
                print(f"[tee_http] member {m} timed out after {self.member_timeout:.0f}s "
                      f"(h{height}) => treated as unreachable, quorum decided by the rest",
                      file=sys.stderr, flush=True)
                unreachable.append(m)
                continue
            except urllib.error.URLError as e:
                unreachable.append(m)
                continue
            except Exception as e:
                unreachable.append(m)
                continue
            if not r.get("ok"):
                refused.append(m)
                refused_reasons[m] = r.get("error")
                continue
            sig = bytes.fromhex(r["partial_sig"])
            if len(sig) != _MS.SIG_LEN:
                refused.append(m)
                continue
            partials[m] = sig
            try:
                _scs[m] = (str(r["state_commit"]), str(r["state_commit_prev"]),
                           str(r["state_digest"]))
            except (KeyError, TypeError):
                refused.append(m)
                refused_reasons[m] = "the member did not return a state commitment (cannot verify ledger continuity)"
                partials.pop(m, None)
                continue
            if r.get("state_delta"):
                _deltas[m] = r["state_delta"]
            for _p in (r.get("pages_sealed") or []):
                if isinstance(_p, dict) and _p.get("h") and _p.get("blob"):
                    _pages.setdefault(m, {})[str(_p["h"]).lower()] = _p["blob"]

        _good, _bad = {}, {}
        for m, s in partials.items():
            try:
                pk_hex = (self.pubkeys.get(m) or "")
                pk = bytes.fromhex(pk_hex) if isinstance(pk_hex, str) else bytes(pk_hex)
                if pk and _MS.verify([pk], msg, s, 1):
                    _good[m] = s
                else:
                    _bad[m] = "the member signature failed independent verification (bad signature / not the registry key)"
            except Exception as e:
                _bad[m] = f"member signature verification raised: {type(e).__name__}: {e}"
        if _bad:
            refused.extend(_bad)
            refused_reasons.update(_bad)
            for _m in _bad:
                _deltas.pop(_m, None)
            print(f"[tee_http] ⚠ h{height} dropped bad signatures: {sorted(_bad)}"
                  f" (each failed independent verification; removed from the aggregate and their state deltas dropped)",
                  flush=True)
        partials = _good
        for _m in list(_scs):
            if _m not in _good:
                _scs.pop(_m, None)

        _sc_set = {v for v in _scs.values()}
        if partials and len(_sc_set) != 1:
            raise TEEHttpError(
                "member state commitments disagree (the ledger forked / member state was swapped; aggregation refused): "
                + str({m: (_scs[m][0] or "")[:16] for m in sorted(_scs)}))
        _sc_out = _sc_pv_out = _sd_out = None
        if _sc_set:
            _sc_out, _sc_pv_out, _sd_out = next(iter(_sc_set))
            _bh = _hdr_hash(chain_id, height, prev, txroot, _hdr.get("ts", 0))
            if not (_SC.is_commit_hex(_sc_out) and _SC.is_commit_hex(_sc_pv_out)
                    and _SC.is_commit_hex(_sd_out)):
                raise TEEHttpError(f"invalid state commitment format: {_sc_out!r}/{_sd_out!r}")
            if _SC.step(_sc_pv_out, _bh, _sd_out) != _sc_out:
                raise TEEHttpError(
                    "the state commitment is inconsistent with (sc_prev, header hash, sd) => the member implementation is broken")

        if refused:
            _enough = len(partials) >= self.t
            print(f"[tee_http] ⚠ h{height} members refused to sign: {refused}"
                  f" ({'quorum is still met, the block can be produced' if _enough else 'not enough usable signatures, this block will fail'}"
                  f"; lagging members are backfilled by x / _ensure_loaded on restart)"
                  f"\n  refusal reasons={refused_reasons}", flush=True)
        if len(partials) < self.t:
            _err = TEEHttpError(
                f"not enough usable signatures: {len(partials)} < quorum={self.t}"
                f" (unreachable={unreachable or 'none'}, refused={refused or 'none'}, "
                f"members={self.members})"
                + (f"\n  refusal details={refused_reasons}" if refused_reasons else ""))
            _err.refused = list(refused)
            _err.refused_reasons = dict(refused_reasons)
            _err.unreachable = list(unreachable)
            raise _err

        chosen = sorted(partials.items(),
                        key=lambda kv: self._member_index(kv[0]))
        sig = _MS.aggregate([s for _, s in chosen])
        if not _MS.verify_registered(self.pubkeys, [m for m, _ in chosen],
                                     msg, sig, self.t):
            raise TEEHttpError(
                "the aggregated multisig failed registry verification (member/pubkey/quorum mismatch)")
        self._persist(chain_id, _deltas)
        for _m, _pm in _pages.items():
            self._persist_pages(chain_id, _m, _pm)
        return {"multisig": sig.hex(),
                "signers": [m for m, _ in chosen],
                "mark": mark,
                "state_commit": _sc_out, "state_commit_prev": _sc_pv_out,
                "state_digest": _sd_out,
                "t": self.t, "n": len(self.members),
                "unreachable": unreachable, "refused": refused,
                "refused_reasons": {m: str(r)[:400]
                                    for m, r in refused_reasons.items()}}

    def member_cursor(self, member: str, chain_id: str) -> dict:
        url = self.endpoints[member].rstrip("/") + "/verified?chain=" + str(chain_id)
        r = _get(url)
        return {"hash": r.get("x_hash"), "x_height": r.get("x_height"),
                "y_hash": r.get("y_hash"), "y_height": r.get("y_height")}

    def member_ychain(self, member: str, chain_id: str):
        url = self.endpoints[member].rstrip("/") + "/verified?chain=" + str(chain_id)
        try:
            return int(_get(url).get("y_height", _get(url).get("ychain_height", -1)))
        except Exception:
            return None

    def sync_member(self, member: str, chain_id: str, block_datas: list) -> dict:
        url = self.endpoints[member].rstrip("/") + "/sign"
        ok = 0
        fails = []
        for bd in block_datas:
            try:
                r = _post(url, {"block_data": _jsonable(bd),
                                "mark": _jsonable(bd.get("mark"))}, timeout=120)
            except Exception as e:
                fails.append(f"h{bd.get('header', {}).get('height')}: "
                             f"{type(e).__name__}: {e}")
                break
            if r.get("ok"):
                ok += 1
                if r.get("state_delta"):
                    self._persist(chain_id, {member: r["state_delta"]})
                _pm = {}
                for _p in (r.get("pages_sealed") or []):
                    if isinstance(_p, dict) and _p.get("h") and _p.get("blob"):
                        _pm[str(_p["h"]).lower()] = _p["blob"]
                if _pm:
                    self._persist_pages(chain_id, member, _pm)
            else:
                fails.append(f"h{bd.get('header', {}).get('height')}: "
                             f"{str(r.get('error'))[:160]}")
                break
        return {"ok": ok, "failed": fails}

