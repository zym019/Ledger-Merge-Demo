
from __future__ import annotations

import base64
import os
import sys
import threading

import bls_multisig as _MS
from enclave_core import StateStore, TeeError
from tee_verify import TEEReject, to_plain
from model import y_block_digest

from . import keygen
from .enclave import SimEnclave, make

BACKEND = "sim"

SIG_LEN = _MS.SIG_LEN

def _state_dir() -> str:
    return os.environ.get("POC_TEE_STATE_DIR") or ""


def snapshot_every() -> int:
    return int(os.environ.get("POC_TEE_SNAPSHOT_EVERY") or 100)
_PROBE = b"demo-sim-probe"

_CACHE = {}
_CACHE_LOCK = threading.Lock()


class TeeSimError(TEEReject):
    pass


def _sk_bytes(v) -> bytes:
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str):
        return bytes.fromhex(v)
    return int(v).to_bytes(32, "big")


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


class MultisigTEE:

    backend = BACKEND

    def __init__(self, tee_cfg, t: int = None):
        cfg = dict(tee_cfg) if isinstance(tee_cfg, dict) else {}
        if t is not None and isinstance(tee_cfg, dict) and "members" not in tee_cfg:
            keys = {str(k): _sk_bytes(v) for k, v in (tee_cfg or {}).items()}
            members = [str(k) for k in sorted(keys, key=lambda x: int(x))]
            self.t = int(t)
            pubkeys = {}
        else:
            cfg = dict(tee_cfg or {})
            members = [str(m) for m in cfg["members"]]
            keys = {str(k): _sk_bytes(v) for k, v in (cfg.get("keys") or {}).items()}
            self.t = int(cfg["t"])
            pubkeys = {str(k): str(v).lower()
                       for k, v in (cfg.get("bls_pubkeys") or {}).items()}

        if not members:
            raise TeeSimError("the sim backend has no member set (params.threshold.members)")
        if not 0 < self.t <= len(members):
            raise TeeSimError(f"invalid quorum parameters: t={self.t}, n={len(members)}")

        self.members = members
        _ypk = cfg.get("y_pubkey_hex") or cfg.get("y_pubkey")
        self.y_pubkey = (bytes.fromhex(_ypk) if isinstance(_ypk, str) and _ypk
                         else (_ypk if isinstance(_ypk, (bytes, bytearray))
                               else None))
        self.enclaves = {}
        for m in members:
            sk = keys.get(m)
            if sk is None:
                raise TeeSimError(f"the sim backend has no private key for member {m} (config.tee.keys)")
            self.enclaves[m] = make(m, sk.hex(), self.t, self.members,
                                    y_pubkey=self.y_pubkey)
        self.pubkeys = pubkeys or {m: _MS.pk_from_sk(keys[m]).hex()
                                   for m in members}
        _bad = [m for m in members
                if m not in self.pubkeys
                or self.pubkeys[m] != _MS.pk_from_sk(keys[m]).hex()]
        if _bad:
            raise TeeSimError(
                f"sim private keys do not match the member pubkey registry: {_bad}\n"
                f"  -> sim_key.json and y.tee_bls_pubkeys are not the same key set (modes mixed up?)")

        self.store = StateStore(_state_dir()) if _state_dir() else None
        self.restored = {}
        self._since_snap = {}
        if self.store:
            self._restore()

    def _chains_of(self, member: str) -> list:
        import glob as _g
        out = set()
        for p in (_g.glob(self.store.snapshot_path(member, "*"))
                  + _g.glob(self.store.wal_path(member, "*"))):
            base = os.path.basename(p)
            tail = base[len("state_%s_" % member):]
            for suf in (".sealed", ".wal", ".old"):
                if tail.endswith(suf):
                    tail = tail[: -len(suf)]
            if tail:
                out.add(tail)
        return sorted(out)

    def _restore(self) -> None:
        for m in self.members:
            chains = self._chains_of(m)
            if not chains:
                self.restored[m] = None
                continue
            _notes = []
            for c in chains:
                snap, deltas = self.store.load(m, c)
                if not snap and not deltas:
                    continue
                try:
                    if snap:
                        self.enclaves[m].import_snapshot(snap, expect_chain=c)
                    _n, _stop = self.enclaves[m].load_deltas(deltas)
                except (TeeError, ValueError) as e:
                    self.enclaves[m].reset_state()
                    _notes.append(f"{c}: restore failed: {e}")
                    continue
                _notes.append(f"{c}: snapshot+{_n} WAL entries"
                              + (f" ({len(deltas) - _n} entries do not chain)" if _stop else ""))
            self.restored[m] = "; ".join(_notes) or None

    def _persist(self, chain_id: str, deltas: dict) -> None:
        if not self.store:
            return
        for m, blob_b64 in deltas.items():
            try:
                self.store.append_delta(m, chain_id, base64.b64decode(blob_b64))
            except Exception as _e:
                print(f"[tee_sim] ⚠ failed to persist the state delta of member {m}: {_e}",
                      file=sys.stderr, flush=True)
                continue
            n = int(self._since_snap.get(m, 0)) + 1
            self._since_snap[m] = n
            if n >= snapshot_every():
                try:
                    self.store.commit_snapshot(
                        m, chain_id, self.enclaves[m].export_snapshot(chain_id))
                    self._since_snap[m] = 0
                except Exception:
                    pass

    def _probe_signature(self) -> bytes:
        chosen = self.members[: self.t]
        return _MS.aggregate([self.enclaves[m].probe_signature(_PROBE)
                              for m in chosen])

    def verified(self, chain_id: str) -> dict:
        return {m: self.enclaves[m].verified_hash(chain_id) for m in self.members}

    def ychain_height(self, chain_id: str = None) -> int:
        hs = []
        for m in self.members:
            try:
                hs.append(int(self.enclaves[m].ychain_height()))
            except Exception:
                continue
        return min(hs) if hs else -1

    def attest_block(self, chain_id, height, prev, txroot, mark, block_data=None):
        if not block_data:
            raise TeeSimError(
                "the sim backend also requires block_data (the enclave recomputes independently and will not accept a header only)")
        bd = to_plain(block_data)
        payload = {"block_data": bd, "mark": to_plain(mark)}

        partials, msgs, _deltas = {}, {}, {}
        _scs = {}
        refused, why = [], {}
        _seg_all = (bd or {}).get("y_chain_new") or []
        _trimmed = 0
        for m in self.members:
            _pl = payload
            if _seg_all:
                _cy = int(self.enclaves[m].ychain_height())
                _trim = [it for it in _seg_all if _yh_height(it) > _cy]
                if len(_trim) != len(_seg_all):
                    _pl = dict(payload)
                    _b2 = dict(payload.get("block_data") or {})
                    _b2["y_chain_new"] = _trim
                    _pl["block_data"] = _b2
                    _trimmed += 1
            try:
                r = self.enclaves[m].ecall_verify_and_sign(_pl)
            except TeeError as e:
                refused.append(m)
                why[m] = str(e)
                continue
            sig = bytes.fromhex(r["partial_sig"])
            if len(sig) != SIG_LEN:
                refused.append(m)
                continue
            partials[m] = sig
            msgs[m] = r["msg"]
            try:
                _scs[m] = (str(r["state_commit"]), str(r["state_commit_prev"]),
                           str(r["state_digest"]))
            except (KeyError, TypeError):
                refused.append(m)
                why[m] = "the member did not return a state commitment (cannot verify ledger continuity)"
                partials.pop(m, None)
                msgs.pop(m, None)
                continue
            if r.get("state_delta"):
                _deltas[m] = r["state_delta"]

        if len(partials) < self.t:
            _first = next((f"{m}: {t}" for m, t in why.items()), "")
            _err = TeeSimError(
                f"not enough usable signatures: {len(partials)} < quorum={self.t}"
                f" (refused={refused or 'none'}, members={self.members})"
                + (f"; first refusal reason: {_first}" if _first else ""))
            _err.refused = list(refused)
            _err.refused_reasons = dict(why)
            _err.unreachable = []
            raise _err
        chosen = sorted(partials.keys(), key=self.members.index)
        if len({msgs[m] for m in chosen}) != 1:
            raise TeeSimError("the enclaves computed different messages to sign (implementation bug, aggregation refused)")
        msg = bytes.fromhex(msgs[chosen[0]])
        _sc_set = {_scs[m] for m in chosen if m in _scs}
        if len(_sc_set) != 1:
            raise TeeSimError(
                "member state commitments disagree (the ledger forked / member state was swapped; aggregation refused): "
                + str({m: (_scs.get(m) or ("",))[0][:16] for m in chosen}))
        _sc_out, _sc_pv_out, _sd_out = next(iter(_sc_set))

        sig = _MS.aggregate([partials[m] for m in chosen])
        if not _MS.verify_registered(self.pubkeys, chosen, msg, sig, self.t):
            raise TeeSimError(
                "the aggregated multisig failed registry verification (member/pubkey/quorum mismatch)")
        self._persist(chain_id, _deltas)
        return {"multisig": sig.hex(), "signers": chosen, "mark": mark,
                "state_commit": _sc_out, "state_commit_prev": _sc_pv_out,
                "state_digest": _sd_out,
                "t": self.t, "n": len(self.members), "refused": refused}

    def describe(self) -> dict:
        return {"backend": self.backend, "t": self.t, "n": len(self.members),
                "members": list(self.members),
                "pubkeys": {m: p[:16] + "…" for m, p in self.pubkeys.items()},
                "isolated": False,
                "enclaves": [e.describe() for e in self.enclaves.values()]}


def coordinator(tee_cfg, t: int = None) -> MultisigTEE:
    key = (int(t) if t is not None else None,
           tuple(str(m) for m in (tee_cfg.get("members") or [])),
           (tee_cfg.get("y_pubkey_hex") or "").lower(),
           tuple(sorted((str(k), _sk_bytes(v))
                        for k, v in (tee_cfg.get("keys") or {}).items())))
    with _CACHE_LOCK:
        inst = _CACHE.get(key)
        if inst is None:
            inst = MultisigTEE(tee_cfg, t)
            _CACHE[key] = inst
    return inst
