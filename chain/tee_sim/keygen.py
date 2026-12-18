
from __future__ import annotations

import contextlib
import json
import os
import time

import bls_multisig


def generate(t: int, members: list) -> dict:
    members = [str(m) for m in members]
    keys, pubs = {}, {}
    for m in members:
        sk, pk = bls_multisig.keygen()
        keys[m] = sk.hex()
        pubs[m] = pk.hex()
    return {"v": 2, "members": members, "t": int(t),
            "keys": keys, "pubkeys": pubs}


def _valid(data: dict, t: int, members: list) -> bool:
    try:
        if not (isinstance(data, dict)
                and [str(m) for m in data.get("members") or []] == [str(m) for m in members]
                and int(data.get("t", -1)) == int(t)
                and set((data.get("keys") or {}).keys()) == set(map(str, members))
                and set((data.get("pubkeys") or {}).keys()) == set(map(str, members))):
            return False
        for m in members:
            sk = bytes.fromhex(str(data["keys"][str(m)]))
            if bls_multisig.pk_from_sk(sk).hex() != str(data["pubkeys"][str(m)]).lower():
                return False
        return True
    except Exception:
        return False


def _read(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _write(path: str, data: dict):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


@contextlib.contextmanager
def _lock(path: str, timeout: float = 20.0):
    deadline = time.time() + timeout
    fd = None
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(path) > 120:
                    os.unlink(path)
                    continue
            except OSError:
                pass
            if time.time() > deadline:
                raise SystemExit(f"sim keygen timed out waiting for the lock: {path} (delete it and retry)")
            time.sleep(0.2)
    try:
        yield
    finally:
        if fd is not None:
            os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(path)


def load_or_create(path: str, t: int, members: list) -> dict:
    data = _read(path)
    if _valid(data, t, members):
        return data
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with _lock(path + ".lock"):
        data = _read(path)
        if _valid(data, t, members):
            return data
        data = generate(t, members)
        _write(path, data)
        return data
