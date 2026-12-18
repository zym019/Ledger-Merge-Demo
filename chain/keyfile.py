import hashlib

BAL_TAG = b"pocdemo/bal_salt/v1"
NODE_TAG = b"pocdemo/node/v1"
ACCT_TAG = b"pocdemo/account/v1"
USER_MASTER_TAG = b"pocdemo/user-master/v1"
BLS_TAG = b"pocdemo/bls-master/v1"


def tagged(tag: bytes, node_salt: str, *parts: str) -> bytes:
    out = bytearray(tag)
    salt_b = bytes.fromhex(str(node_salt or ""))
    if len(salt_b) != 32:
        raise ValueError(f"node_salt must be 32-byte hex (64 chars), got {len(salt_b)}B")
    out += salt_b
    for p in parts:
        pb = str(p).encode("utf-8")
        if b"\x00" in pb:
            raise ValueError("the domain dimension must not contain NUL")
        out += b"\x00" + pb
    return bytes(out)


def _mod_n(digest: bytes, order: int) -> int:
    v = int.from_bytes(digest, "big") % order
    return v or 1


def derive_node_priv(node_salt: str, node_id: str, order: int) -> int:
    return _mod_n(hashlib.sha256(tagged(NODE_TAG, node_salt, node_id)).digest(), order)


def derive_account_priv(node_salt: str, node_id: str, account: str, order: int) -> int:
    return _mod_n(hashlib.sha256(
        tagged(ACCT_TAG, node_salt, node_id, account)).digest(), order)


def derive_user_master_priv(node_salt: str, order: int) -> int:
    return _mod_n(hashlib.sha256(tagged(USER_MASTER_TAG, node_salt)).digest(), order)


def derive_bls_seed(node_salt: str) -> bytes:
    return tagged(BLS_TAG, node_salt)


def derive_bal_salt(node_salt: str) -> str:
    return hashlib.sha256(tagged(BAL_TAG, node_salt)).hexdigest()


def load_or_create(data_root: str, node_id: str,
                   with_bal: bool = False, log=print, cfg: dict = None) -> dict:
    _c = cfg or {}
    cfg_salt = str(_c.get("salt") or "")
    if not cfg_salt and isinstance(_c.get("node"), dict):
        cfg_salt = str((_c["node"] or {}).get("salt") or "")
    if not cfg_salt:
        raise ValueError(
            f"[{node_id}] the config has no node.salt -- the salt lives only in config.<n>.json (never on disk). "
            f"run chain/init_anchors.py first to generate it and write it back.")
    return {"node_salt": cfg_salt,
            "bal_salt": derive_bal_salt(cfg_salt) if with_bal else None}
