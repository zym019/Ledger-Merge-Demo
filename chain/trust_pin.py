
import hashlib
import json
import os
import time


VERSION = 1
PUB_LEN = 96


class TrustPinError(ValueError):

    def __init__(self, msg, code="TRUST_ANCHOR"):
        super().__init__(msg)
        self.code = code


def fingerprint_of(pub: bytes, n: int = 16) -> str:
    return "sha256:" + hashlib.sha256(bytes(pub)).hexdigest()[:n]


def _norm(pub) -> bytes:
    if isinstance(pub, (bytes, bytearray)):
        b = bytes(pub)
    else:
        s = str(pub or "").strip()
        if s[:2].lower() == "0x":
            s = s[2:]
        try:
            b = bytes.fromhex(s)
        except ValueError:
            raise TrustPinError(f"P_pub is not hex: {s[:32]}...", code="TRUST_ANCHOR_FMT")
    if len(b) != PUB_LEN:
        raise TrustPinError(
            f"P_pub must be {PUB_LEN} bytes (a compressed G2 point), got {len(b)}B",
            code="TRUST_ANCHOR_FMT")
    if b.count(0) == len(b):
        raise TrustPinError("P_pub must not be all zeros", code="TRUST_ANCHOR_FMT")
    try:
        from blspy import G2Element
        G2Element.from_bytes(b)
    except ImportError:
        pass
    except Exception:
        raise TrustPinError("P_pub is not a valid compressed G2 point", code="TRUST_ANCHOR_FMT")
    return b


class TrustPinStore:

    def __init__(self, path: str, chain_id: str = "", log=None):
        self.path = str(path)
        self.chain_id = str(chain_id or "")
        self.log = log or (lambda *_a: None)
        self._cache = None

    def load(self, refresh: bool = False) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                raw = json.load(f) or {}
        except FileNotFoundError:
            raw = {}
        except (OSError, ValueError):
            raw = {}
        if not isinstance(raw, dict) or not raw.get("bls_pub"):
            raw = {}
        self._cache = raw
        return raw

    def pub(self) -> bytes:
        raw = self.load()
        if not raw:
            return None
        try:
            return bytes.fromhex(str(raw.get("bls_pub") or ""))
        except ValueError:
            return None

    def status(self) -> dict:
        raw = self.load()
        if not raw:
            return {"pinned": False, "path": self.path, "chain_id": self.chain_id}
        _pub = str(raw.get("bls_pub") or "")
        return {"pinned": True, "path": self.path,
                "chain_id": raw.get("chain_id") or self.chain_id,
                "bls_pub": _pub,
                "fingerprint": raw.get("fingerprint") or fingerprint_of(
                    bytes.fromhex(_pub) if _pub else b""),
                "pinned_at": raw.get("pinned_at"),
                "pinned_at_iso": raw.get("pinned_at_iso"),
                "source": raw.get("source"),
                "rotated_from": raw.get("rotated_from"),
                "note": raw.get("note") or ""}

    def set(self, pub, source: str = "cli", force: bool = False,
            note: str = "") -> dict:
        _b = _norm(pub)
        old = self.load(refresh=True)
        if old:
            _old_b = bytes.fromhex(str(old.get("bls_pub") or "")) if old.get("bls_pub") else b""
            if _old_b == _b:
                return {"changed": False, **self.status()}
            if not force:
                raise TrustPinError(
                    f"the trust root is already pinned to {fingerprint_of(_old_b)}; refusing to change it to "
                    f"{fingerprint_of(_b)}: changing P_pub means a different system; confirm manually and "
                    f"re-pin with --force (the old fingerprint is recorded in rotated_from)",
                    code="TRUST_ANCHOR_PINNED")
        rec = {"version": VERSION, "chain_id": self.chain_id,
               "bls_pub": _b.hex(), "fingerprint": fingerprint_of(_b),
               "pinned_at": int(time.time()),
               "pinned_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                              time.gmtime()),
               "source": str(source or "cli"),
               "rotated_from": (fingerprint_of(bytes.fromhex(old["bls_pub"]))
                                if (force and old.get("bls_pub")) else None),
               "note": str(note or "")}
        self._write(rec)
        self._cache = rec
        if rec["rotated_from"]:
            self.log(f"[trust] ★ trust root rotated: {rec['rotated_from']} -> "
                     f"{rec['fingerprint']} (if this rotation was not planned, stop and investigate now)")
        else:
            self.log(f"[trust] trust root pinned: {rec['fingerprint']} ({self.path})")
        return {"changed": True, **self.status()}

    def bind_expected(self, expected_pub, actual_pub=None) -> dict:
        _e = str(expected_pub or "").strip()
        if not _e:
            return self.status()
        _b = _norm(_e)
        if actual_pub is not None and bytes(actual_pub) != _b:
            raise TrustPinError(
                f"the configured trust root {fingerprint_of(_b)} does not match the node's actual P_pub "
                f"{fingerprint_of(bytes(actual_pub))}: the master key changed (system swap /"
                f"config edit), refusing to start. Once confirmed, sync params.offline_trust_pub "
                f"and rotate the trust root", code="TRUST_ANCHOR_MISMATCH")
        _cur = self.pub()
        if _cur is None:
            self.set(_b, source="config")
        elif _cur != _b:
            raise TrustPinError(
                f"the configured trust root {fingerprint_of(_b)} does not match the pinned "
                f"{fingerprint_of(_cur)}: refusing to start", code="TRUST_ANCHOR_MISMATCH")
        return self.status()

    def _write(self, rec: dict):
        _dir = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(_dir, exist_ok=True)
        _tmp = self.path + ".tmp"
        with open(_tmp, "w", encoding="utf-8") as f:
            json.dump(rec, f, ensure_ascii=False, indent=2, sort_keys=True)
        try:
            os.chmod(_tmp, 0o600)
        except OSError:
            pass
        os.replace(_tmp, self.path)


def _main(argv=None):
    import argparse
    p = argparse.ArgumentParser(
        prog="trust_pin.py",
        description="pin the system BLS master public key P_pub on this host (pin once; changing it = a different system)")
    p.add_argument("--data", help="node data dir (= storage.root; the pin lives under it)")
    p.add_argument("--path", help="pin file path directly (takes precedence over --data)")
    p.add_argument("--chain", default="", help="chain id (recorded only; guessed from the config by default)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show", help="show the current trust root and fingerprint")
    s1 = sub.add_parser("set", help="pin P_pub")
    s1.add_argument("pub", help="96B compressed G2 point hex (the string on the key-issuance receipt)")
    s1.add_argument("--force", action="store_true", help="rotate the trust root (audited)")
    s1.add_argument("--source", default="cli")
    s1.add_argument("--note", default="")
    s2 = sub.add_parser("check", help="check whether a hex equals the pinned value")
    s2.add_argument("pub")
    a = p.parse_args(argv)

    _path = a.path or (os.path.join(a.data, "trust_anchor.json") if a.data else "")
    if not _path:
        p.error("--data <node data dir> or --path <pin file> is required")
    st = TrustPinStore(_path, chain_id=a.chain)
    try:
        if a.cmd == "show":
            _s = st.status()
            if not _s.get("pinned"):
                print(f"not pinned: {_path}\n"
                      f"  copy P_pub from the key-issuance receipt and run:\n"
                      f"  python3 {os.path.basename(__file__)} --data "
                      f"{a.data or '…'} set <96B hex>")
                return 1
            for k in ("bls_pub", "fingerprint", "chain_id", "pinned_at_iso",
                      "source", "rotated_from", "note", "path"):
                print(f"{k:14} {_s.get(k)}")
            return 0
        if a.cmd == "set":
            r = st.set(a.pub, source=a.source, force=a.force, note=a.note)
            print(("updated" if r.get("changed") else "unchanged (it was already this key)")
                  + f":{r.get('fingerprint')}  {r.get('bls_pub')}")
            return 0
        if a.cmd == "check":
            _cur = st.pub()
            _b = _norm(a.pub)
            _ok = bool(_cur) and _cur == _b
            print(("match" if _ok else "mismatch") +
                  f": given {fingerprint_of(_b)} / local "
                  f"{fingerprint_of(_cur) if _cur else 'not pinned'}")
            return 0 if _ok else 2
    except TrustPinError as e:
        print(f"[{e.code}] {e}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
