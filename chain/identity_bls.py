import calendar
import hashlib
import time as _time

from blspy import G1Element, G2Element

DST = b"XCHAIN_IDKEY_BLS_V1_"
H2_DOMAIN = b"XCHAIN_IDKEY_H2_V1_"
SIG_DST = b"XCHAIN_IDKEY_SIG_V2_"
Q_DOMAIN = b"XCHAIN_IDKEY_Q_V2_"

PK_LEN = 96
SIG_LEN = 48
ID_PRIV_LEN = 32

R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001

BACKEND = "blspy"

_G1_ZERO = G1Element()
_G2_ZERO = G2Element()
_G1_GEN = G1Element.generator()
_G2_GEN = G2Element.generator()


def _h2(msg: bytes) -> int:
    d = hashlib.sha256(H2_DOMAIN + bytes(msg)).digest()
    return int.from_bytes(d, "big") % R or 1


def _q_of(identity: str) -> int:
    d = hashlib.sha256(Q_DOMAIN + str(identity).encode("utf-8")).digest()
    return int.from_bytes(d, "big") % R or 1


def _msg_g1(msg: bytes) -> G1Element:
    return G1Element.from_message(bytes(msg), SIG_DST)


def _scalar_mul(point, k: int):
    k = int(k) % R
    r = _G1_ZERO if isinstance(point, G1Element) else _G2_ZERO
    a = point
    while k:
        if k & 1:
            r = r + a
        a = a + a
        k >>= 1
    return r


def _g1_of(identity: str) -> G1Element:
    return G1Element.from_message(str(identity).encode("utf-8"), DST)


def master_from_seed(seed: bytes) -> int:
    d = hashlib.sha256(bytes(seed)).digest()
    return int.from_bytes(d, "big") % R or 1


def master_pub(master_priv: int) -> bytes:
    v = int(master_priv)
    if not (0 < v < R):
        raise ValueError("master_priv must be within 1..r-1")
    return bytes(_scalar_mul(_G2_GEN, v))


def identity_priv(master_priv: int, identity: str) -> bytes:
    v = int(master_priv)
    if not (0 < v < R):
        raise ValueError("master_priv must be within 1..r-1")
    return (v * _q_of(identity) % R).to_bytes(ID_PRIV_LEN, "big")


def sign_with_identity_priv(d_bytes: bytes, msg: bytes) -> bytes:
    if len(bytes(d_bytes)) != ID_PRIV_LEN:
        raise ValueError(f"d(id) must be a {ID_PRIV_LEN}B scalar"
                         f" (not a 48B G1 point)")
    d = int.from_bytes(bytes(d_bytes), "big") % R
    if d == 0:
        raise ValueError("d(id) must not be 0")
    return bytes(_scalar_mul(_msg_g1(msg), d))


def sign(master_priv: int, identity: str, msg: bytes) -> bytes:
    return sign_with_identity_priv(identity_priv(master_priv, identity), msg)


def verify(pub_master_bytes: bytes, identity: str, msg: bytes,
           sig_bytes: bytes) -> bool:
    try:
        if len(pub_master_bytes) != PK_LEN or len(sig_bytes) != SIG_LEN:
            return False
        sig = G1Element.from_bytes(bytes(sig_bytes))
        p_pub = G2Element.from_bytes(bytes(pub_master_bytes))
        if sig == _G1_ZERO or p_pub == _G2_ZERO:
            return False
        lhs = sig.pair(_G2_GEN)
        rhs = _scalar_mul(_msg_g1(msg), _q_of(identity)).pair(p_pub)
        return bytes(lhs) == bytes(rhs)
    except Exception:
        return False


KEY_ID_SEP = "-"
KEY_ID_DATE_LEN = 8
KEY_ID_MIN_YEAR = 2020
KEY_ID_MAX_YEAR = 2100
KEY_ID_MAX_SUBJECT = 130
KEY_ID_MAX_ID = KEY_ID_MAX_SUBJECT + 1 + KEY_ID_DATE_LEN


def split_key_id(key_id: str):
    s = str(key_id or "")
    if len(s) <= KEY_ID_DATE_LEN + 1:
        return s, None, None
    tail = s[-(KEY_ID_DATE_LEN + 1):]
    if tail[0] != KEY_ID_SEP or not tail[1:].isdigit():
        return s, None, None
    subject = s[:-(KEY_ID_DATE_LEN + 1)]
    if not subject:
        return s, None, "the identity key has no subject (expected subject-YYYYMMDD)"
    if len(subject) > KEY_ID_MAX_SUBJECT:
        return subject, None, (f"identity key subject too long: {len(subject)} > "
                               f"{KEY_ID_MAX_SUBJECT} chars")
    _bad = check_key_subject(subject)
    if _bad:
        return subject, None, _bad
    ymd = tail[1:]
    try:
        d = _time.strptime(ymd, "%Y%m%d")
        if not (KEY_ID_MIN_YEAR <= d.tm_year <= KEY_ID_MAX_YEAR):
            return subject, None, f"identity key year out of range: {d.tm_year}"
    except ValueError as e:
        return subject, None, f"invalid identity key date ({ymd}): {e}"
    return subject, ymd, None


def key_id_deadline_ms(key_id: str):
    subject, ymd, err = split_key_id(key_id)
    if err:
        raise ValueError(err)
    if ymd is None:
        raise ValueError(
            "an identity key must carry an expiry suffix (form bob-20271231): "
            "without a date there is no way to bound the usable window after a leak")
    y, m, d = int(ymd[:4]), int(ymd[4:6]), int(ymd[6:8])
    return subject, calendar.timegm((y, m, d, 0, 0, 0)) * 1000 + 86400 * 1000


def check_key_subject(subject: str) -> str:
    s = str(subject or "")
    if not s:
        return "the identity key has no subject (expected subject-YYYYMMDD)"
    if s[0].isdigit():
        if len(s) != KEY_ID_MAX_SUBJECT:
            return (f"a subject starting with a digit must be {KEY_ID_MAX_SUBJECT} chars of pubkey hex"
                    f" (got {len(s)})")
        try:
            raw = bytes.fromhex(s)
        except ValueError:
            return "a subject starting with a digit must be valid hex"
        if len(raw) != 65 or raw[0] != 0x04:
            return "a pubkey subject must be a 65B uncompressed key (04...)"
        return ""
    if "~" in s:
        from model import offline_addr_shape
        if offline_addr_shape(s) is None:
            return "a subject containing '~' must be a valid offline address userId~YYYYMMDD~N"
        return ""
    if len(s) > KEY_ID_DATE_LEN + 1 and s[-(KEY_ID_DATE_LEN + 1)] == KEY_ID_SEP \
            and s[-KEY_ID_DATE_LEN:].isdigit():
        return ("a userId subject must not end with -YYYYMMDD (it would be read as an expiry suffix; rename it)")
    return ""

def format_key_id(subject: str, ymd: str) -> str:
    s = f"{str(subject)}{KEY_ID_SEP}{str(ymd)}"
    _sub, _ymd, err = split_key_id(s)
    if err:
        raise ValueError(err)
    if _ymd is None:
        raise ValueError(f"the date must be 8 digits: {ymd!r}")
    return s


def default_key_expiry(days: int = 365, now_ms: int = None) -> str:
    _now = int(now_ms if now_ms is not None else _time.time() * 1000)
    _d = _time.gmtime(_now / 1000.0 + int(days) * 86400)
    return _time.strftime("%Y%m%d", _d)
