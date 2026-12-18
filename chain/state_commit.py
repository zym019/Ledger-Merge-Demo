
import json as _json

from model import blake3_bytes_hex, block_header_hash_hex
from zkcore.hashing import HASH_BYTES
HASH_HEX_LEN = HASH_BYTES * 2
ZERO_HEX = "00" * HASH_BYTES

DOMAIN = b"TEE_STATE_V1"
SC_DOMAIN = b"TEE_SC_V1"
SEP = b"\x1f"

SD_SCHEME = "ledger-digest-v1"
SD_SCHEME_IMPLIED = "ledger-digest-v1"
SD_SCHEME_PAGED = "paged-tree-v2"


def check_scheme(rec, scheme: str = None) -> tuple:
    want = str(scheme or SD_SCHEME)
    got = str((rec or {}).get("sd_scheme") or SD_SCHEME_IMPLIED)
    if got != want:
        return (False,
                f"sd scheme {got!r} != expected {want!r}"
                f" (the ledger commitment algorithm changed: old WAL/sealed snapshots cannot be hot-upgraded,"
                f"delete state_*.wal / state_*.sealed and replay from genesis)")
    return (True, "")


def _amt(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _addr_repr(a) -> str:
    if a is None:
        return ""
    if isinstance(a, (bytes, bytearray)):
        return bytes(a).hex()
    if isinstance(a, str):
        return a
    try:
        return _json.dumps(a, sort_keys=True, ensure_ascii=False,
                           separators=(",", ":"))
    except (TypeError, ValueError):
        return str(a)


def _xin_pairs(xin) -> list:
    out = []
    for e in (xin or ()):
        if isinstance(e, (list, tuple)) and len(e) >= 2:
            out.append((str(e[0]).lower(), str(e[1])))
        else:
            out.append((str(e).lower(), ""))
    out.sort()
    return out


def ledger_digest(chain_id: str, ledger: dict) -> str:
    L = ledger or {}
    us = L.get("utxos") or {}
    parts = [DOMAIN, SEP, b"chain=", str(chain_id).encode("utf-8"), SEP,
             b"utxo_n=", str(len(us)).encode()]
    for k in sorted(us):
        v = us[k] or {}
        parts += [SEP, b"u", SEP, str(k).encode("utf-8"), SEP,
                  str(_amt(v.get("amount"))).encode(), SEP,
                  str(v.get("dst") or "").encode("utf-8"), SEP,
                  str(_amt(v.get("slot"))).encode(), SEP,
                  _addr_repr(v.get("addr")).encode("utf-8")]
    xs = sorted(str(x).lower() for x in (L.get("xout_seen") or ()))
    parts += [SEP, b"xout_n=", str(len(xs)).encode()]
    for x in xs:
        parts += [SEP, b"o", SEP, x.encode()]
    xi = _xin_pairs(L.get("xin_seen"))
    parts += [SEP, b"xin_n=", str(len(xi)).encode()]
    for k, s in xi:
        parts += [SEP, b"i", SEP, k.encode(), SEP, s.encode("utf-8")]
    parts += [SEP, b"bal=", str(_amt(L.get("balance"))).encode()]
    aa = sorted(str(x).lower() for x in (L.get("used_auths") or ()))
    parts += [SEP, b"auth_n=", str(len(aa)).encode()]
    for x in aa:
        parts += [SEP, b"a", SEP, x.encode()]
    return blake3_bytes_hex(b"".join(parts))


def genesis_commit(chain_id: str) -> str:
    return blake3_bytes_hex(DOMAIN + SEP + b"genesis" + SEP
                            + str(chain_id).encode("utf-8"))


def step(prev_commit: str, block_hash_hex: str, state_digest_hex: str) -> str:
    return blake3_bytes_hex(
        SC_DOMAIN + SEP + str(prev_commit or "").lower().encode() + SEP
        + str(block_hash_hex or "").lower().encode() + SEP
        + str(state_digest_hex or "").lower().encode())


def commit(chain_id: str, prev_commit, block_hash_hex: str, ledger: dict):
    sd = ledger_digest(chain_id, ledger)
    prev = prev_commit or genesis_commit(chain_id)
    return step(prev, block_hash_hex, sd), sd


def commit_paged(chain_id: str, prev_commit, block_hash_hex: str,
                 state_root_hex: str):
    sd = str(state_root_hex or "").lower()
    if not is_commit_hex(sd):
        raise ValueError(f"state_root must be 32B hex: {str(state_root_hex)[:16]}...")
    prev = prev_commit or genesis_commit(chain_id)
    return step(prev, block_hash_hex, sd), sd


def is_commit_hex(x) -> bool:
    try:
        s = str(x)
        return len(s) == HASH_HEX_LEN and all(c in "0123456789abcdef" for c in s.lower())
    except Exception:
        return False


def check_chain(recorded, chain_id: str, height: int, prev: str,
                txroot: str, ts: int, tee: dict):
    if not isinstance(tee, dict):
        return False, "missing the multisig bundle (tee)"
    sc = tee.get("state_commit")
    scp = tee.get("state_commit_prev")
    sd = tee.get("state_digest")
    if not (is_commit_hex(sc) and is_commit_hex(scp) and is_commit_hex(sd)):
        return False, ("missing the state commitment (state_commit/state_commit_prev/"
                       "state_digest) or it has an invalid format")
    if recorded is None:
        if int(height) != 0:
            return False, f"no state commitment anchor yet, but h{height} arrived (y must see h0 first)"
        if str(scp).lower() != genesis_commit(chain_id):
            return False, (f"h0's state_commit_prev is not the genesis sentinel"
                           f"({str(scp)[:16]}…)")
    else:
        if int(height) != int(recorded[0]) + 1:
            return False, (f"heights are not contiguous: sc is recorded up to h{recorded[0]}, "
                           f"but h{height} arrived")
        if str(scp).lower() != str(recorded[1]).lower():
            return False, ("state commitment chain broken: this block's sc_prev "
                           f"{str(scp)[:16]}... != the previous block's record "
                           f"{str(recorded[1])[:16]}…"
                           " (a member ledger was swapped / an old snapshot was used / a block was skipped)")
    bh = block_header_hash_hex({"chain_id": str(chain_id),
                                "height": int(height), "prev": str(prev),
                                "txroot": str(txroot), "ts": int(ts)})
    if step(scp, bh, sd) != str(sc).lower():
        return False, "the state commitment is inconsistent with (sc_prev, header hash, sd)"
    return True, ""


__all__ = ["ledger_digest", "genesis_commit", "step", "commit", "commit_paged",
           "is_commit_hex", "check_chain", "check_scheme",
           "SD_SCHEME", "SD_SCHEME_IMPLIED", "SD_SCHEME_PAGED"]
