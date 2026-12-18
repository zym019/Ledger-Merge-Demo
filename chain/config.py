import hashlib
import json
import os

from secp256k1 import privkey_to_pubkey, sign
from model import canonical, set_chain_numbers
import keyfile
import bls_multisig as _MS

_TEE_WARNED = set()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEMO_ROOT = os.path.dirname(BASE_DIR)
DEFAULT_PATH = os.path.join(DEMO_ROOT, "config.y.json")


def cfg_path(node_id: str, profile: str = "") -> str:
    name = (f"config.{node_id}.json" if not profile
            else f"config.{profile}.{node_id}.json")
    return os.path.join(DEMO_ROOT, name)


def load_named(name: str) -> dict:
    p = os.path.join(DEMO_ROOT, f"config.{name}.json")
    if not os.path.isfile(p):
        return {}
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def tee_cfg() -> dict:
    return load_named("tee")


def zkp_cfg() -> dict:
    return load_named("zkp")


class PathCheckError(RuntimeError):
    pass


_ZKP_ALIAS = {"python-placeholder": "python-noproof", "placeholder": "python-noproof",
              "noproof": "python-noproof", "python-noproof": "python-noproof",
              "rust-nova": "binius64", "nova": "binius64"}


def zkp_backend(cfg: dict) -> str:
    _b = (os.environ.get("DEMO_ZKP_BACKEND")
          or cfg["params"].get("zkp_backend", "binius64")).lower()
    _b = _ZKP_ALIAS.get(_b, _b)
    if _b in ("rust-nova", "nova"):
        _b = "binius64"
    if _b not in ("binius64", "python-noproof"):
        raise ValueError(f"invalid zkp_backend: {_b!r} (must be binius64; python-noproof is for tests only)")
    if _b == "python-noproof" and \
            os.environ.get("POC_ALLOW_NOPROOF", "") not in ("1", "true", "True"):
        raise ValueError(
            "zkp_backend=python-noproof is for tests only (it produces no SNARK and verify can self-compute).\n"
            "  to use it set POC_ALLOW_NOPROOF=1; deploy with binius64 (or the tee mode).")
    return _b


def proof_mode(cfg: dict = None) -> str:
    _c = cfg or {}
    _m = (os.environ.get("DEMO_PROOF_MODE")
          or ((_c.get("params") or {}).get("proof_mode")) or "both")
    _m = str(_m).strip().lower()
    _m = {"zkp": "zk", "tee-only": "tee", "tee_only": "tee"}.get(_m, _m)
    if _m not in ("both", "zk", "tee"):
        raise ValueError(f"invalid proof_mode: {_m!r} (must be zk / tee; both is for demos only)")
    return _m


def check_paths(cfg: dict, need_zk=None) -> dict:
    if need_zk is None:
        need_zk = (zkp_backend(cfg) == "binius64"
                   and proof_mode(cfg) != "tee")
    errs, warns = [], []
    data_root = cfg["node"]["data_root"]
    try:
        os.makedirs(data_root, exist_ok=True)
    except OSError as e:
        errs.append(f"cannot create the data dir: {data_root} ({e.strerror or e})")
    else:
        if not os.access(data_root, os.W_OK):
            errs.append(f"data dir is not writable: {data_root}")

    info = {"data_root": data_root, "zk_exe": "", "params_dir": ""}
    if need_zk:
        from zkcore import zk_export as ZE
        try:
            info["zk_exe"] = ZE.require_exe()
        except RuntimeError as e:
            errs.append(str(e))
    for w in warns:
        print(f"[path] warning: {w}", flush=True)
    if errs:
        raise PathCheckError(
            "config path self-check failed (relative paths resolve from the demo root: %s)\n  - %s"
            % (DEMO_ROOT, "\n  - ".join(errs)))
    return info
N_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _abs(path: str) -> str:
    p = os.path.expanduser(str(path))
    p = p if os.path.isabs(p) else os.path.join(DEMO_ROOT, p)
    return os.path.normpath(p)


SCHEMA_VERSION = 12


def derive_privkey(seed: str) -> int:
    return int.from_bytes(hashlib.sha256(seed.encode()).digest(), "big") % N_ORDER


def account_seed(salt: str, node_id: str, account: str) -> str:
    return f"{salt}:{node_id}:{account}"


def node_seed(salt: str, node_id: str, name: str = "node") -> str:
    return f"{salt}:{node_id}:{name}"


def _deep_merge(dst: dict, ov: dict) -> dict:
    for k, v in ov.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v
    return dst


def load(path: str = None, profile: str = None) -> dict:
    cfg_path = path or DEFAULT_PATH
    with open(cfg_path, encoding="utf-8") as f:
        raw = json.load(f)
    prof = (profile if profile is not None
            else (os.environ.get("DEMO_PROFILE") or "")).strip()
    if prof:
        ov = (raw.get("profiles") or {}).get(prof)
        if not ov:
            raise ValueError(f"{cfg_path}: undefined profile {prof!r}")
        raw = _deep_merge(json.loads(json.dumps(raw)), ov)
    cfg = json.loads(json.dumps(raw))
    cfg["_path"] = cfg_path

    params = cfg["params"]
    cfg["storage_root"] = _abs(cfg.get("storage", {}).get("root", "data"))

    node = cfg["node"]
    nid = node["id"]
    node["data_root"] = _abs(node.get("data_root") or os.path.join(
        cfg.get("storage", {}).get("root", "data"), nid))
    node["bind_host"] = str(node.get("bind_host") or node.get("host") or "0.0.0.0")
    _adv = str(node.get("advertise_host") or "").strip()
    if not _adv:
        _adv = ("127.0.0.1" if node["bind_host"] in ("0.0.0.0", "::", "*", "")
                else node["bind_host"])
    node["self_url"] = f"http://{_adv}:{node['port']}"
    import keyfile as _kf
    _keys = _kf.load_or_create(node["data_root"], nid, with_bal=False,
                               log=lambda *a, **k: None, cfg=node)
    cfg["node_salt"] = _keys["node_salt"]
    cfg["salt_source"] = "config.node.salt"
    node["accounts"] = list(node.get("accounts", []))
    cfg["node"] = node

    nums = {k: int(v) for k, v in (cfg.get("peers") or {}).items()}
    nums.setdefault(nid, int(node["num"]))
    set_chain_numbers(nums)
    cfg["chain_num"] = nums

    ycfg = cfg["y"]
    ycfg.setdefault("id", "y")
    ycfg.setdefault("num", 4)
    ycfg.setdefault("host", "127.0.0.1")
    ycfg["url"] = ycfg.get("url") or f"http://{ycfg['host']}:{ycfg['port']}"
    y_pub_hex = (ycfg.get("pubkey") or "").lower()
    if not y_pub_hex:
        raise ValueError(
            f"{cfg_path}: y.addr is missing (a public parameter; x uses it to verify mint/burn authorizations locally;"
            f"regenerate it with config_gen.py)")
    cfg["y_url"] = ycfg["url"]
    cfg["y_pubkey_hex"] = y_pub_hex
    cfg["y_pubkey_bytes"] = bytes.fromhex(y_pub_hex)

    node_priv = None
    node_pub_hex = ""
    if nid == ycfg.get("id", "y"):
        node_priv = keyfile.derive_node_priv(cfg["node_salt"], nid, N_ORDER)
        node_pub_hex = privkey_to_pubkey(node_priv).hex()
        if y_pub_hex != node_pub_hex:
            raise ValueError(
                f"{cfg_path}: y.addr does not match the pubkey derived from this node's salt: "
                f"{y_pub_hex} != {node_pub_hex} (the salt or the pubkey was changed; they must agree)")
    cfg["node_priv"] = node_priv
    cfg["node_priv_hex"] = f"{node_priv:064x}" if node_priv is not None else ""
    cfg["node_pubkey_hex"] = node_pub_hex
    cfg["node_pubkey_bytes"] = bytes.fromhex(node_pub_hex) if node_pub_hex else b""

    if "tee_enabled" not in params:
        raise ValueError(
            f"{cfg_path}: params.tee_enabled is not declared explicitly -- it must be true or false.\n"
            f"  This field has no default: omitting it does not mean off, it only makes this node refuse to start (TEE is the"
            f"  trust root of dual proving; silently disabling it becomes believed-signed-actually-not). Write false to turn it off.")
    if params.get("tee_enabled"):
        _tc = tee_cfg()
        _th = _tc.get("threshold") or params.get("threshold") or {"t": 2, "n": 3}
        _t, _n = int(_th["t"]), int(_th["n"])
        _members = [str(m) for m in (_tc.get("members") or _th.get("members")
                                     or params.get("tee_members")
                                     or [f"x{i}" for i in range(1, _n + 1)])]
        _backend = (os.environ.get("DEMO_TEE_BACKEND")
                    or params.get("tee_backend") or _tc.get("backend") or "").lower()
        if not _backend:
            _backend = ("http" if (params.get("tee_endpoints")
                                   or _tc.get("endpoints")) else "sim")
        if _backend == "sim" and \
                os.environ.get("POC_ALLOW_SIM", "") not in ("1", "true", "True"):
            raise ValueError(
                "tee_backend=sim is for tests only (the enclave shares the chain process and private keys sit in cleartext on disk,"
                "it is not a real TEE).\n"
                "  to use it set POC_ALLOW_SIM=1; deploy with http (gramine + standalone enclave).")
        _reg = {str(k): str(v).lower()
                for k, v in (ycfg.get("tee_bls_pubkeys") or {}).items()}
        if _backend == "http":
            _is_y = (nid == ycfg.get("id", "y"))
            _eps = (params.get("tee_endpoints") or _tc.get("endpoints") or {})
            _eps = {str(k): str(v) for k, v in (_eps or {}).items()}
            if not _is_y and set(_eps) != set(_members):
                raise ValueError(
                    f"tee_endpoints does not match the member set: {sorted(_eps)} != {sorted(_members)}")
            _miss = [m for m in _members if m not in _reg]
            _bad = [m for m in _members if m in _reg and not _MS.is_pk48(_reg[m])]
            if _miss or _bad:
                raise ValueError(
                    f"y.tee_bls_pubkeys is incomplete (missing {_miss or 'none'}, invalid {_bad or 'none'}).\n"
                    f"  The multisig verifies against the member pubkey registry; the chain side cannot derive those keys elsewhere.\n"
                    f"  -> run keygen once to write the registry: python3 tee/keygen.py"
                    f"(if the keys changed, wipe data/)")
            if len(set(_reg[m] for m in _members)) != len(_members):
                raise ValueError("y.tee_bls_pubkeys has duplicate pubkeys (member keys must be independent)")
            _f, _q = _MS.bft_params(_n)
            if _t < _q or 2 * _t <= _n:
                raise ValueError(
                    f"invalid BFT parameters: quorum t={_t} is too small for n={_n}"
                    f" (requires t>={_q}=2f+1 and 2t>n; disqualifying a member does not lower the bar)")
            cfg["tee"] = {
                "backend": "http", "t": _t, "n": _n, "members": _members,
                "endpoints": _eps,
                "bls_pubkeys": {m: _reg[m] for m in _members},
            }
        elif _backend == "sim":
            from tee_sim.keygen import load_or_create as _sim_load
            _sim_env = str(os.environ.get("DEMO_SIM_KEYFILE") or "").strip()
            _kf = _abs(_sim_env or _tc.get("sim_keyfile")
                       or params.get("tee_sim_keyfile")
                       or os.path.join("tee", "data", "sim_key.json"))
            _km = _sim_load(_kf, _t, _members)
            cfg["tee"] = {
                "backend": "sim", "t": _t, "n": _n, "members": _members,
                "keys": dict(_km["keys"]),
                "bls_pubkeys": dict(_km["pubkeys"]),
                "sim_keyfile": _kf,
            }
            _decl_sim = ({} if _sim_env else
                         {str(k): str(v).lower()
                          for k, v in (_tc.get("sim_pubkeys") or {}).items()})
            if _decl_sim and _decl_sim != cfg["tee"]["bls_pubkeys"]:
                _a = ", ".join(f"{m}={cfg['tee']['bls_pubkeys'][m][:16]}…" for m in _members)
                _b = ", ".join(f"{m}={_decl_sim.get(m, '')[:16]}…" for m in _members)
                raise ValueError(
                    f"sim_key.json member pubkeys do not match config.tee.json:sim_pubkeys:\n"
                    f"  file   = {_a}\n"
                    f"  config = {_b}\n"
                    f"  -> sim_key.json was replaced, or the config comes from another deployment.\n"
                    f"  to really rotate keys: delete tee/data/sim_key.json, wipe data/ and rerun keygen.")
            if not _decl_sim:
                _k = ("sim_noreg", tuple(sorted(cfg["tee"]["bls_pubkeys"].items())))
                if _k not in _TEE_WARNED:
                    _TEE_WARNED.add(_k)
                    print(f"[tee] backend=sim: using the independent keys in {os.path.basename(_kf)} "
                          f"(registry: {len(cfg['tee']['bls_pubkeys'])} entries); "
                          f"config.tee.json has no sim_pubkeys, cannot verify (run keygen to write them back)")
        else:
            raise ValueError(
                f"invalid params.tee_backend: {_backend!r} (must be sim/http)")
        cfg["tee_backend"] = _backend
    else:
        cfg["tee"] = None
        cfg["tee_backend"] = "off"

    user_master = None
    if cfg.get("tee"):
        user_master = keyfile.derive_user_master_priv(cfg["node_salt"], N_ORDER)
    cfg["user_master"] = user_master

    try:
        from identity_bls import master_from_seed, master_pub
        _seed = keyfile.derive_bls_seed(cfg.get("node_salt") or "")
        cfg["bls_master"] = master_from_seed(_seed)
        cfg["bls_pub"] = master_pub(int(cfg["bls_master"])).hex()
    except Exception:
        cfg["bls_master"] = None
        cfg["bls_pub"] = None

    accounts = {}
    if user_master is not None:
        from chain import derive_user_priv
        for name in node["accounts"]:
            priv = derive_user_priv(user_master, name)
            accounts[name] = {"priv": priv, "pub": privkey_to_pubkey(priv).hex()}
    else:
        for name in node["accounts"]:
            priv = keyfile.derive_account_priv(cfg["node_salt"], nid, name, N_ORDER)
            accounts[name] = {"priv": priv, "pub": privkey_to_pubkey(priv).hex()}
    cfg["accounts"] = accounts

    cfg["chain_cfg"] = {"id": nid, "num": int(node["num"]),
                         "host": node.get("host", "127.0.0.1"),
                         "port": node["port"],
                         "y_url": cfg["y_url"], "self_url": node["self_url"],
                         "data_root": node["data_root"],
                         "accounts": list(node["accounts"]),
                         "genesis_bal_commit": cfg.get("genesis_bal_commit")}
    cfg["proof_mode"] = proof_mode(cfg)
    return cfg


def chain_config(cfg: dict, chain_id: str) -> dict:
    nid = cfg["node"]["id"]
    if chain_id != nid:
        raise KeyError(
            f"config file {cfg['_path']} belongs to node {nid} and does not contain chain {chain_id}"
            f" (x1/x2/x3/y each have their own config file)")
    return cfg["chain_cfg"]


def sign_auth(cfg: dict, payload: dict) -> str:
    if not cfg.get("node_priv"):
        raise ValueError("this node holds no private keys (only y issues authorizations)")
    return sign(cfg["node_priv"], canonical(payload)).hex()


def main_print(cfg: dict):
    n = cfg["node"]
    print(f"config file   : {cfg['_path']}")
    print(f"this node     : {n['id']}  port {n['port']}  chain no {n['num']}")
    print(f"data dir      : {n['data_root']}")
    print(f"salt source   : {cfg.get('salt_source')}   accounts {n['accounts']}")
    print(f"y url (public): {cfg['y_url']}")
    print(f"y pub (public): {cfg['y_pubkey_hex']}")
    if cfg.get("node_pubkey_hex"):
        print(f"node pubkey   : {cfg['node_pubkey_hex']}")
    _tb = cfg.get("tee_backend", "off")
    _warn = (" (dev/test mode: private keys live in this process, **not a TEE**)"
             if _tb == "sim" else
             " (deployment mode: keys only inside the enclave, the chain process holds none)" if _tb == "http" else "")
    print(f"TEE           : {'enabled' if cfg.get('tee') else 'disabled'} backend={_tb} {_warn}".rstrip())
    for name, a in cfg["accounts"].items():
        print(f"  {name:<8} pub={a['pub']}")


if __name__ == "__main__":
    import sys
    _args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if "--pubkey" in sys.argv:
        _c = load(_args[0] if _args else None)
        print("node_pubkey  :", _c["node_pubkey_hex"])
        for _n, _a in _c["accounts"].items():
            print(f"account {_n:<8}: {_a['pub']}")
    else:
        main_print(load(_args[0] if _args else None))
