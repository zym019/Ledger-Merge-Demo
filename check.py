#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE
CHAIN = os.path.join(ROOT, "chain")
sys.path.insert(0, CHAIN)

CHAIN_NODES = ("y", "x1", "x2", "x3")
TEE_MEMBERS = ("t1", "t2", "t3", "t4")
ALL_CONFIGS = CHAIN_NODES + TEE_MEMBERS

BLS_PK_LEN = 96
SECP_PK_LEN = 65


class Report:

    def __init__(self, quiet: bool = False):
        self.errors: list = []
        self.notes: list = []
        self.skips: list = []
        self.n_ok = 0
        self.quiet = quiet

    def err(self, tag: str, msg: str):
        self.errors.append((tag, msg))
        if not self.quiet:
            print(f"  [FAIL] {tag}: {msg}", flush=True)

    def note(self, tag: str, msg: str):
        self.notes.append((tag, msg))
        self.n_ok += 1
        if not self.quiet:
            print(f"  [ ok ] {tag}: {msg}", flush=True)

    def skip(self, tag: str, msg: str):
        self.notes.append((tag, msg))
        self.skips.append(tag)
        if not self.quiet:
            print(f"  [skip] {tag}: {msg}", flush=True)


def load_json(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def hexeq(a, b) -> bool:
    try:
        return bytes.fromhex(str(a)) == bytes.fromhex(str(b))
    except (ValueError, TypeError):
        return str(a).lower() == str(b).lower()


def short(v, n: int = 12) -> str:
    s = str(v or "")
    return s[:n] + "..." if len(s) > n else s


def load_configs(rep: Report) -> dict:
    cfgs = {}
    for name in ALL_CONFIGS:
        p = os.path.join(ROOT, f"config.{name}.json")
        if not os.path.isfile(p):
            rep.err("cfg", f"missing config file config.{name}.json")
            continue
        try:
            cfgs[name] = load_json(p)
        except Exception as e:
            rep.err("cfg", f"failed to parse config.{name}.json: {e}")
    return cfgs


def load_tee_cfg(rep: Report) -> dict:
    p = os.path.join(ROOT, "config.tee.json")
    if not os.path.isfile(p):
        rep.err("cfg", "missing config file config.tee.json")
        return {}
    try:
        return load_json(p)
    except Exception as e:
        rep.err("cfg", f"failed to parse config.tee.json: {e}")
        return {}


def check_pubkeys(rep: Report, cfgs: dict, tee: dict):
    if not rep.quiet:
        print("\n== A. public-key configuration consistency ==", flush=True)

    if not cfgs:
        return

    ypub = {}
    for name, c in cfgs.items():
        v = ((c.get("y") or {}).get("pubkey") or "")
        if not v:
            rep.err("A1", f"config.{name}.json is missing y.pubkey")
            continue
        ypub[name] = str(v).lower()
    if ypub:
        vals = set(ypub.values())
        if len(vals) == 1:
            rep.note("A1", f"y.pubkey is identical across {len(ypub)} configs ({short(list(vals)[0])}...)")
        else:
            groups = {}
            for n, v in ypub.items():
                groups.setdefault(v, []).append(n)
            detail = "; ".join(
                f"{short(v)}...  <-  {','.join(sorted(ns))}" for v, ns in groups.items())
            rep.err("A1", f"y.pubkey differs across configs ({len(vals)} distinct values): {detail}")

    regs = {}
    for name, c in cfgs.items():
        reg = (c.get("y") or {}).get("tee_bls_pubkeys") or {}
        regs[name] = {str(k): str(v).lower() for k, v in reg.items()}
    if regs:
        base_name = max(regs, key=lambda n: len(regs[n]))
        base = regs[base_name]
        if not base:
            rep.skip("A2", "no config defines the tee_bls_pubkeys registry (skipping the remaining registry checks)")
        else:
            bad = []
            for name, reg in sorted(regs.items()):
                if reg != base:
                    only_a = sorted(set(base) - set(reg))
                    only_b = sorted(set(reg) - set(base))
                    diff = sorted(k for k in set(base) & set(reg) if base[k] != reg[k])
                    why = []
                    if only_a:
                        why.append(f"missing {only_a}")
                    if only_b:
                        why.append(f"extra {only_b}")
                    if diff:
                        why.append(f"value differs {diff}")
                    bad.append(f"config.{name}.json ({', '.join(why) or 'inconsistent overall'})")
            if bad:
                rep.err("A2", "tee_bls_pubkeys registry differs across configs:"
                             + "; ".join(bad))
            else:
                rep.note("A2", f"tee_bls_pubkeys registry is identical across {len(regs)} configs"
                               f" ({len(base)} members)")

            tee_members = [str(m) for m in (tee.get("members") or [])]
            if tee_members:
                extra = sorted(set(base) - set(tee_members))
                miss = sorted(set(tee_members) - set(base))
                if extra or miss:
                    rep.err("A3", f"registry member set differs from config.tee.json:members:"
                                 f" extra {extra or 'none'}, missing {miss or 'none'}")
                else:
                    rep.note("A3", f"registry member set == config.tee.json:members"
                                   f" ({tee_members})")

            try:
                import bls_multisig as MS
                have_bls = MS.AVAILABLE
            except Exception:
                have_bls = False
            illegal = []
            for m, v in sorted(base.items()):
                try:
                    b = bytes.fromhex(v)
                except (ValueError, TypeError):
                    illegal.append(f"{m} (not hex)")
                    continue
                if len(b) != BLS_PK_LEN:
                    illegal.append(f"{m} (length {len(b)}B != 48B)")
                elif have_bls and not MS.is_pk48(v):
                    illegal.append(f"{m} (not a valid G1 point)")
            if illegal:
                rep.err("A4", "illegal member public key(s) in the registry: " + ", ".join(illegal))
            else:
                rep.note("A4", f"{len(base)} member public keys are all valid {BLS_PK_LEN}B G2 points")
            dup = {}
            for m, v in sorted(base.items()):
                dup.setdefault(v, []).append(m)
            dups = [ns for ns in dup.values() if len(ns) > 1]
            if dups:
                rep.err("A4", "duplicate member public keys in the registry (member keys must be independent):"
                             + "; ".join(",".join(ns) for ns in dups))
            elif base:
                rep.note("A4", "member public keys are pairwise distinct")

    t_th = tee.get("threshold") or {}
    if t_th:
        t, n = int(t_th.get("t", -1)), int(t_th.get("n", -1))
        t_members = [str(m) for m in (t_th.get("members") or [])]
        f = (n - 1) // 3 if n >= 1 else 0
        quorum = 2 * f + 1
        if n < 1 or t < quorum or 2 * t <= n:
            rep.err("A5", f"illegal BFT parameters in config.tee.json: t={t}, n={n}"
                         f" (require t>={quorum}=2f+1 and 2t>n)")
        else:
            rep.note("A5", f"config.tee.json threshold is legal (t={t}, n={n}, quorum={quorum})")
        th_bad = False
        for name, c in sorted(cfgs.items()):
            pth = ((c.get("params") or {}).get("threshold") or {})
            if not pth:
                continue
            pt, pn = int(pth.get("t", -1)), int(pth.get("n", -1))
            pmem = [str(m) for m in (pth.get("members") or [])]
            if (pt, pn) != (t, n) or (t_members and pmem and pmem != t_members):
                th_bad = True
                rep.err("A5", f"params.threshold in config.{name}.json "
                             f"(t={pt}, n={pn}, members={pmem}) differs from config.tee.json "
                             f"(t={t}, n={n}, members={t_members})")
        if not th_bad:
            rep.note("A5", "params.threshold matches config.tee.json on every node")

    eps = {str(k): str(v) for k, v in (tee.get("endpoints") or {}).items()}
    if eps:
        tee_members = [str(m) for m in (tee.get("members") or [])]
        if tee_members and set(eps) != set(tee_members):
            rep.err("A6", f"endpoints key set {sorted(eps)} != members {tee_members}")
        else:
            rep.note("A6", f"endpoints key set == members ({len(eps)} entries)")
        port_bad = False
        for m in sorted(eps):
            cfg_m = cfgs.get(m)
            if not cfg_m:
                continue
            want_port = (cfg_m.get("node") or {}).get("tee_port")
            ep = eps[m]
            ep_port = ep.rsplit(":", 1)[-1] if ":" in ep else ""
            if want_port is not None and str(want_port) != str(ep_port):
                port_bad = True
                rep.err("A6", f"endpoint port {ep_port} of member {m} differs from "
                             f"node.tee_port {want_port} in config.{m}.json")
        if not port_bad:
            rep.note("A6", "endpoint ports match each member node.tee_port")

    sim_pubs = {str(k): str(v).lower() for k, v in (tee.get("sim_pubkeys") or {}).items()}
    sim_kf_rel = tee.get("sim_keyfile") or os.path.join("tee", "data", "sim_key.json")
    sim_kf = sim_kf_rel if os.path.isabs(sim_kf_rel) else os.path.join(ROOT, sim_kf_rel)
    if not os.path.isfile(sim_kf):
        rep.skip("A7", f"no {os.path.relpath(sim_kf, ROOT)} (sim mode not initialized, skipping)")
    elif not sim_pubs:
        rep.err("A7", f"{os.path.relpath(sim_kf, ROOT)} exists, but config.tee.json:sim_pubkeys "
                     f"is empty => cannot check whether sim keys match the configured public keys")
    else:
        try:
            km = load_json(sim_kf)
            file_pubs = {str(k): str(v).lower() for k, v in (km.get("pubkeys") or {}).items()}
        except Exception as e:
            rep.err("A7", f"failed to parse {os.path.relpath(sim_kf, ROOT)}: {e}")
            file_pubs = None
        if file_pubs is not None:
            try:
                _want_t = int((tee.get("threshold") or {}).get("t", -1))
                _want_m = sorted(str(m) for m in (tee.get("members") or []))
                _got_t = int(km.get("t", -1))
                _got_m = sorted(str(m) for m in (km.get("members") or []))
            except (TypeError, ValueError):
                _want_t, _got_t, _want_m, _got_m = -1, -2, [], ["?"]
            if _got_t != _want_t or _got_m != _want_m:
                rep.err("A7", f"t/members in {os.path.relpath(sim_kf, ROOT)} do not match "
                             f"config.tee.json: t={_got_t}/{_want_t}, "
                             f"members={_got_m}/{_want_m} => a sim start would rewrite the keys")
            else:
                rep.note("A7", f"t/members match config.tee.json (t={_got_t}, "
                              f"{len(_got_m)} members)")
            if file_pubs != sim_pubs:
                diff = sorted(set(file_pubs) ^ set(sim_pubs)) or \
                    sorted(k for k in set(file_pubs) & set(sim_pubs)
                           if file_pubs[k] != sim_pubs[k])
                rep.err("A7", f"config.tee.json:sim_pubkeys differs from the public keys in "
                             f"{os.path.relpath(sim_kf, ROOT)}: {diff}")
            else:
                rep.note("A7", f"sim_pubkeys match {os.path.relpath(sim_kf, ROOT)}"
                               f" ({len(sim_pubs)} members)")

    sealed_dir = os.path.join(ROOT, "tee", "data", "tee_sealed")
    reg = {}
    for _n in ("y",) + tuple(ALL_CONFIGS):
        _r = regs.get(_n) or {}
        if _r:
            reg = _r
            break
    checked = 0
    sealed_bad = False
    for m in sorted(TEE_MEMBERS):
        pub_file = os.path.join(sealed_dir, m + ".pub")
        if not os.path.isfile(pub_file):
            continue
        checked += 1
        try:
            with open(pub_file, encoding="utf-8") as f:
                disk = f.read().strip().lower()
        except OSError as e:
            sealed_bad = True
            rep.err("A8", f"failed to read {os.path.relpath(pub_file, ROOT)}: {e}")
            continue
        if m not in reg:
            sealed_bad = True
            rep.err("A8", f"{os.path.relpath(pub_file, ROOT)} exists, but member {m} is not in the registry")
        elif not hexeq(disk, reg[m]):
            sealed_bad = True
            rep.err("A8", f"public key in {os.path.relpath(pub_file, ROOT)} differs from the registry:"
                         f"{short(disk)}...  != {short(reg[m])}... "
                         f" (keys were regenerated but the registry was not updated => quorum never assembles)")
    if checked and not sealed_bad:
        rep.note("A8", f"{checked} sealed public keys match the registry")
    elif not checked:
        rep.skip("A8", "no tee/data/tee_sealed/*.pub (http mode not keygen-ed, skipping)")

    y_cfg = cfgs.get("y")
    if y_cfg and (y_cfg.get("y") or {}).get("pubkey"):
        salt, _src = _salt_of(rep, "y", y_cfg, tag="A9")
        if not salt:
            pass
        else:
            try:
                import config as C
                import keyfile as _KF
                from secp256k1 import privkey_to_pubkey
                derived = privkey_to_pubkey(
                    _KF.derive_node_priv(salt, "y", C.N_ORDER)).hex()
                declared = str((y_cfg.get("y") or {}).get("pubkey") or "").lower()
                if not hexeq(derived, declared):
                    rep.err("A9", f"y.pubkey does not match the value derived from y's node_salt: "
                                 f"config {short(declared)}... vs derived {short(derived)}..."
                                 f" (salt and pubkey are not a pair => x cannot verify y's authorizations)")
                else:
                    rep.note("A9", "y.pubkey matches the pubkey derived from y's node_salt")
            except Exception as e:
                rep.err("A9", f"failed to check the y.pubkey/salt pairing: {e}")
    _sealed_dir = os.path.join(ROOT, "tee", "data", "tee_sealed")
    _blobs = [m for m in sorted(TEE_MEMBERS)
              if os.path.isfile(os.path.join(_sealed_dir, m + ".bin"))]
    _th = (tee.get("threshold") or {})
    _members = [str(m) for m in (tee.get("members") or _th.get("members") or [])]
    _t = int(_th.get("t") or 0)
    _ypub_hex = str(((cfgs.get("y") or {}).get("y") or {}).get("pubkey") or "")
    if not _blobs:
        rep.skip("A10", "no sealed blobs (tee/data/tee_sealed/tN.bin missing; run keygen once)")
    elif not (_members and _t and _ypub_hex):
        rep.err("A10", "cannot rebuild the measurement: threshold.members / threshold.t / y.pubkey missing")
    else:
        try:
            from enclave_core import enclave_config, mrenclave, unseal_share
            import bls_multisig as _BLS
            _yp = bytes.fromhex(_ypub_hex)
            _bad = 0
            for _m in _blobs:
                with open(os.path.join(_sealed_dir, _m + ".bin"), encoding="utf-8") as _f:
                    _blob = bytes.fromhex(_f.read().strip())
                _meas = mrenclave(enclave_config(_m, _t, _members, _yp))
                try:
                    _pk = _BLS.pk_from_sk(bytes.fromhex(unseal_share(_blob, _meas))).hex()
                except Exception as _e:
                    rep.err("A10", f"{_m}: unsealing under the current measurement failed: {_e}")
                    _bad += 1
                    continue
                _want = (regs.get(_m) or {}).get(_m) or (reg or {}).get(_m)
                if _want and not hexeq(_pk, _want):
                    rep.err("A10",
                            f"{_m}: the sealed blob does not unseal to the registered key under the current "
                            f"measurement ({short(_pk)}... != {short(_want)}...) -- the salt / y.pubkey / member "
                            f"set changed without re-running keygen => run python3 tee/keygen.py --force, then clear data/")
                    _bad += 1
            if not _bad:
                rep.note("A10", f"all {len(_blobs)} sealed blobs unseal to the registered keys "
                                f"under the current measurement")
        except Exception as _e:
            rep.err("A10", f"failed to check the sealed blobs against the measurement: {_e}")



def _salt_of(rep: Report, name: str, cfg: dict, tag: str):
    salt = str(((cfg or {}).get("node") or {}).get("salt") or "").strip()
    if not salt:
        rep.err(tag, f"{name}: missing config.node.salt => no identity, anchors cannot be verified"
                     f" (run chain/init_anchors.py to generate it and write it back to the config)")
        return "", ""
    try:
        if len(bytes.fromhex(salt)) != 32:
            raise ValueError("not 32 bytes")
    except (ValueError, TypeError):
        rep.err(tag, f"{name}: node_salt is not 32-byte hex ({short(salt)}...)")
        return "", ""
    return salt, "config"


def check_endpoints(rep: Report, cfgs: dict):
    yn = (cfgs.get("y") or {}).get("node") or {}
    yhost, yport = yn.get("host"), yn.get("port")
    if not yport:
        rep.err("C12", "config.y.json is missing node.port (y's listen port)")
        return
    for name in CHAIN_NODES:
        n = (cfgs.get(name) or {}).get("node") or {}
        if n.get("id") != name:
            rep.err("C12", f"config.{name}.json has node.id={n.get('id')!r}"
                           f" which does not match the file name")
    for name in ("x1", "x2", "x3"):
        e = (cfgs.get(name) or {}).get("y") or {}
        if not e:
            rep.err("C12", f"config.{name}.json has no y section (cannot tell where to register/submit)")
            continue
        if e.get("id") != "y":
            rep.err("C12", f"config.{name}.json has y.id={e.get('id')!r}, expected 'y'")
        if e.get("port") != yport:
            rep.err("C12", f"config.{name}.json has y.port={e.get('port')!r} but "
                           f"config.y.json has node.port={yport} -- this x would register and submit "
                           f"to a different y (the most common misconfiguration with ad-hoc instances)")
            continue
        if e.get("host") != yhost:
            rep.note("C12", f"config.{name}.json has y.host={e.get('host')!r}, while y's "
                            f"node.host={yhost!r} differs (ignore this for multi-host deployments)")
            continue
        rep.note("C12", f"config.{name}.json points at y={yhost}:{yport}, "
                        f"node.id={name} (consistent with config.y.json)")


def check_salt_anchor(rep: Report, cfgs: dict):
    if not rep.quiet:
        print("\n== B. salt -> hash derived-value consistency ==", flush=True)

    try:
        from zkcore.hashing import hash_elems, HASH_TAG
    except Exception as e:
        rep.err("B0", f"failed to load the application-layer hash: {e}")
        return
    rep.note("B0", f"current application-layer hash variant = {HASH_TAG}")

    import keyfile as KF

    salts = {}
    salt_bad = False
    for name in CHAIN_NODES:
        ns, _src = _salt_of(rep, name, cfgs.get(name), tag="B1")
        if not ns:
            salt_bad = True
            continue
        salts[name] = ns
    if salts and not salt_bad:
        rep.note("B1", f"{len(salts)} nodes have a valid salt (32B hex; from config.node.salt)")

    from model import fq_to_hex
    bal_bad = False
    verified = 0
    for name in ("x1", "x2", "x3"):
        c = cfgs.get(name)
        if not c:
            continue
        declared = c.get("genesis_bal_commit")
        if not isinstance(declared, str) or not declared:
            bal_bad = True
            rep.err("B2", f"config.{name}.json is missing genesis_bal_commit")
            continue
        ns = salts.get(name)
        if not ns:
            continue
        try:
            from model import slot_hex
            bal = slot_hex(KF.derive_bal_salt(ns))
            expect = fq_to_hex(hash_elems([int(0), bal]))
        except Exception as e:
            bal_bad = True
            rep.err("B2", f"failed to recompute genesis_bal_commit of config.{name}.json: {e}")
            continue
        verified += 1
        if expect != str(declared).lower():
            bal_bad = True
            rep.err("B2", f"genesis_bal_commit of config.{name}.json does not match"
                         f" the value computed from the current salt + hash variant ({HASH_TAG}): "
                         f"{short(declared)}...  != {short(expect)}... "
                         f" (recompute it with init_anchors.py)")
    if not bal_bad and verified == 3:
        rep.note("B2", f"every x chain's genesis_bal_commit matches the current salt + "
                       f"hash variant ({HASH_TAG})")

    y_cfg = cfgs.get("y")
    if not y_cfg:
        return
    ymap = y_cfg.get("genesis_bal_commit")
    if not isinstance(ymap, dict):
        rep.err("B3", "config.y.json genesis_bal_commit is not a {chain: value} mapping")
        return
    b3_bad = False
    for name in ("x1", "x2", "x3"):
        c = cfgs.get(name)
        if not c:
            continue
        mine = c.get("genesis_bal_commit")
        theirs = ymap.get(name)
        if not isinstance(theirs, str) or not theirs:
            b3_bad = True
            rep.err("B3", f"config.y.json genesis_bal_commit is missing chain {name}")
        elif isinstance(mine, str) and mine and not hexeq(mine, theirs):
            b3_bad = True
            rep.err("B3", f"config.y.json and config.{name}.json have different "
                         f"genesis_bal_commit values: "
                         f"{short(theirs)}...  != {short(mine)}... ")
    if not b3_bad:
        rep.note("B3", "config.y.json genesis_bal_commit matches every x config entry by entry")


def check_manifest_defaults(rep: Report) -> None:
    import re
    sh = os.path.join(ROOT, "tee", "tee_sgx_all.sh")
    try:
        src = open(sh, encoding="utf-8").read()
    except OSError as e:
        rep.err("C9", f"cannot read tee/tee_sgx_all.sh: {e}")
        return
    m = re.search(r'-Dpaged_external="\$\{POC_PAGED_EXTERNAL:-([^}]*)\}"', src)
    if not m:
        rep.err("C9", "tee_sgx_all.sh has no -Dpaged_external default")
    elif m.group(1).strip() != "0":
        rep.err("C9", f"POC_PAGED_EXTERNAL default = {m.group(1)} (must be 0: ledger pages stay inside the enclave)")
    else:
        rep.note("C9", "POC_PAGED_EXTERNAL defaults to 0 (ledger pages inside the enclave)")

    m = re.search(r'-Denclave_size="\$\{DEMO_TEE_ENCLAVE_SIZE:-([^}]*)\}"', src)
    if not m:
        rep.err("C9", "tee_sgx_all.sh has no -Denclave_size default")
    elif m.group(1).strip() != "128M":
        rep.err("C9", f"enclave_size default = {m.group(1)} (must be 128M)")
    else:
        rep.note("C9", "enclave_size defaults to 128M")


def check_runtime(rep: Report, cfgs: dict, tee: dict):
    if not rep.quiet:
        print("\n== C. mode / port / circuit backend consistency ==", flush=True)

    def cmp_field(field, names):
        vals = {}
        for n in names:
            p = ((cfgs.get(n) or {}).get("params") or {})
            if field in p:
                vals[n] = str(p[field]).lower()
        if not vals:
            rep.skip("C1", f"no config writes params.{field}")
            return
        groups = {}
        for n, v in vals.items():
            groups.setdefault(v, []).append(n)
        if len(groups) > 1:
            detail = "; ".join(
                f"{v} <-  {','.join(sorted(ns))}" for v, ns in sorted(groups.items()))
            rep.err("C1", f"params.{field} differs across configs ({len(groups)} distinct values): {detail}")
        else:
            rep.note("C1", f"params.{field} is consistent across {len(vals)} configs"
                           f" ({next(iter(groups))})")
    for f in ("proof_mode", "tee_enabled", "tee_backend",
             "auth_expiry_height", "xout_grind_max"):
        cmp_field(f, ALL_CONFIGS)
    cmp_field("zkp_backend", CHAIN_NODES)

    members = [str(m) for m in (tee.get("members") or [])]
    th = tee.get("threshold") or {}
    if members and th:
        n = int(th.get("n", -1))
        if n != len(members):
            rep.err("C2", f"config.tee.json has threshold.n={n} but "
                          f"{len(members)} members (discovering this while forming a quorum is too late)")
        else:
            rep.note("C2", f"threshold.n == member count ({n})")
    else:
        rep.skip("C2", "config.tee.json has no members or threshold")

    ports = {}
    for n in ALL_CONFIGS:
        nd = ((cfgs.get(n) or {}).get("node") or {})
        for k in ("port", "tee_port"):
            v = nd.get(k)
            if v is None or str(v) == "":
                continue
            ports.setdefault(str(v), []).append(f"{n}.node.{k}")
    dup = [f"{p} <-  {', '.join(o)}" for p, o in sorted(ports.items()) if len(o) > 1]
    if dup:
        rep.err("C3", "port conflict (two nodes would fight over one listen port): " + "; ".join(dup))
    bad_range = []
    for n in ALL_CONFIGS:
        nd = ((cfgs.get(n) or {}).get("node") or {})
        for k in ("port", "tee_port"):
            v = nd.get(k)
            if v is None or str(v) == "":
                continue
            try:
                iv = int(v)
            except (TypeError, ValueError):
                bad_range.append(f"{n}.node.{k}={v!r}(not an integer)")
                continue
            if not (1 <= iv <= 65535):
                bad_range.append(f"{n}.node.{k}={iv}(must be 1..65535)")
    if bad_range:
        rep.err("C3", "invalid port values: " + "; ".join(bad_range))
    if not dup and not bad_range:
        rep.note("C3", f"{len(ports)} listen ports are all distinct (chain nodes + enclave)")

    def _norm(p: str) -> str:
        p = os.path.expanduser(str(p))
        p = p if os.path.isabs(p) else os.path.join(ROOT, p)
        return os.path.normpath(p)

    roots: dict = {}
    for n in ALL_CONFIGS:
        dr = ((cfgs.get(n) or {}).get("node") or {}).get("data_root")
        if dr:
            roots.setdefault(_norm(dr), []).append(n)
    same, nested = [], []
    keys = sorted(roots)
    for i, a in enumerate(keys):
        if len(roots[a]) > 1:
            same.append(f"{a} <-  {','.join(roots[a])}")
        for b in keys[i + 1:]:
            if b != a and b.startswith(a.rstrip("/") + "/"):
                nested.append(f"{a} ({','.join(roots[a])})⊃ {b} ({','.join(roots[b])})")
    if same:
        rep.err("C11", "duplicate data_root (two nodes would overwrite each other's ledger): " + "; ".join(same))
    if nested:
        rep.err("C11", "nested data_root (resetting the parent would delete the child's data): " + "; ".join(nested))
    if not same and not nested:
        rep.note("C11", f"{len(keys)} data_root values do not overlap")

    from zkcore.hashing import HASH_TAG, HASH_BITS as _CIRCUIT_HASH_BITS
    _launch = (os.environ.get("DEMO_PROOF_MODE") or "").strip().lower()
    need_zk = any(
        str(((cfgs.get(n) or {}).get("params") or {}).get("zkp_backend") or "").lower()
        == "binius64" for n in CHAIN_NODES)
    _zk_cfg = load_json(os.path.join(ROOT, "config.zkp.json")) or {}
    _hv = (os.environ.get("POC_HASH") or _zk_cfg.get("hash") or "blake3").strip().lower()
    _bin_name = {
        "blake3": "zk_binius.blake3", "sha256": "zk_binius.sha256",
        "sha3": "zk_binius.sha3", "sha3-384": "zk_binius.sha3-384",
        "sha3-512": "zk_binius.sha3-512",
    }.get(_hv, "zk_binius.blake3")
    exe = os.path.join(ROOT, "zkp", "bin", _bin_name)
    if _launch == "tee":
        rep.skip("C4", "mode=tee (no proving, no SNARK verification) => the circuit binary is not required")
    elif not need_zk:
        rep.skip("C4", "chain nodes do not enable binius64; skipping the circuit binary check")
    elif not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
        rep.err("C4", f"missing executable {os.path.relpath(exe, ROOT)}"
                      f" (in zk mode it only blows up at the first proof, after the block is persisted)")
    else:
        import subprocess
        try:
            r = subprocess.run([exe, "hash"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=30)
            got = json.loads((r.stdout or "").strip())
            rv = str(got.get("hash_variant") or "").lower()
            if r.returncode != 0 or not got.get("ok"):
                rep.err("C4", f"zk_binius hash self-check failed: "
                              f"{(r.stdout or '').strip()[:100]} {(r.stderr or '').strip()[:100]}")
            elif rv != str(HASH_TAG).lower():
                rep.err("C4", f"circuit hash variant differs from the off-chain code: Rust={rv} / "
                              f"Python={HASH_TAG} (check config.zkp.json.hash and POC_HASH agree => "
                              f"zk proofs can never match)")
            elif str(got.get("width_bits") or "") != str(_CIRCUIT_HASH_BITS):
                rep.err("C4", f"circuit value width differs from the off-chain hash: binary={got.get("width_bits")} bit / "
                              f"Python={_CIRCUIT_HASH_BITS} bit (a binary cannot serve a hash of a different value width)")
            elif str(HASH_TAG) not in [str(x) for x in (got.get("supported") or [])]:
                rep.err("C4", f"hash {HASH_TAG} is not in this binary supported set {got.get("supported")} "
                              f"(wrong width binary deployed from zkp/bin/)")
            else:
                rep.note("C4", f"zk_binius executable; hash={rv}, width={got.get("width_bits")} bit, "
                               f"supported={got.get("supported")}")
        except Exception as e:
            rep.err("C4", f"calling zk_binius hash failed: {e}")

    if _launch == "tee":
        rep.skip("C6", "mode=tee (no proving) => skipping the circuit shape cross-check")
    elif not need_zk:
        rep.skip("C6", "chain nodes do not enable binius64; skipping the circuit shape cross-check")
    elif not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
        rep.skip("C6", "the circuit binary is unavailable (already reported by C4)")
    else:
        import subprocess
        try:
            from zkcore.hashing import HASH_TAG as _HT
            import zkcore.step_xaddr as S
            import zkcore.zk_binius as ZB
            r = subprocess.run([exe, "hash", "--digest"], capture_output=True,
                               text=True, encoding="utf-8", errors="replace", timeout=30)
            got = json.loads((r.stdout or "").strip())
            want = {
                "version_tag": ZB.TAG,
                "z_len": S.Z_LEN,
                "z_names": list(S.STATE_NAMES),
                "params": ZB.params_fingerprint(),
                "hash_variant": _HT,
            }
            diffs = [f"{k}: Rust={got.get(k)!r} / off-chain={v!r}"
                     for k, v in want.items() if got.get(k) != v]
            if r.returncode != 0 or not got.get("ok"):
                rep.err("C6", "zk_binius hash --digest self-check failed: "
                              f"{(r.stdout or '').strip()[:120]} "
                              f"{(r.stderr or '').strip()[:120]}")
            elif diffs:
                rep.err("C6", "circuit shape mismatch (the binary and the off-chain sources are not the same build): "
                              + "; ".join(diffs))
            elif str(got.get("shape_digest") or "") != ZB.shape_digest():
                rep.err("C6", f"circuit shape digest mismatch: "
                              f"Rust={str(got.get('shape_digest'))[:16]}...  / "
                              f"off-chain={ZB.shape_digest()[:16]}...")
            else:
                rep.note("C6", f"circuit shape digest matches (Z_LEN={S.Z_LEN},"
                               f"{got.get('params')}, {_HT}, "
                               f"{ZB.shape_digest()[:12]}... )")
        except Exception as e:
            rep.err("C6", f"calling zk_binius hash --digest failed: {e}")

    if _launch == "tee":
        rep.skip("C10", "mode=tee (no proving) => skipping the binary fingerprint gate")
    elif not need_zk:
        rep.skip("C10", "chain nodes do not enable binius64; skipping the binary fingerprint gate")
    elif not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
        rep.skip("C10", "the circuit binary is unavailable (already reported by C4)")
    else:
        import subprocess
        try:
            r = subprocess.run([sys.executable,
                                os.path.join(ROOT, "zkp", "pin.py"), "verify"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
            got = json.loads((r.stdout or "{}").strip() or "{}")
            if r.returncode == 0 and got.get("ok"):
                rep.note("C10", "binary fingerprint matches the recorded one: " + str(got.get("reason") or ""))
            elif got.get("diffs"):
                rep.err("C10", "the binary does not match the recorded fingerprint (sources != deployed binary): "
                              + "; ".join(f"{d.get('what')} ({d.get('why')})"
                                         for d in got["diffs"])
                              + f". Fix: bash zkp/build.sh (rebuilds and re-pins automatically)")
            else:
                rep.err("C10", "the binary fingerprint gate did not pass: "
                              + str(got.get("reason") or (r.stdout or "").strip()[:160]
                                    or (r.stderr or "").strip()[:160]))
        except Exception as e:
            rep.err("C10", f"calling zkp/pin.py verify failed: {e}")

    try:
        import zkcore.step_xaddr as S
        rep.note("C5", f"off-chain circuit shape: Z_LEN={S.Z_LEN}, depth "
                       f"{S.KDEPTH}/{S.DEPTH}/{S.TXDEPTH}/{S.YDEPTH}/{S.TREE_Y_DEPTH}, "
                       f"{len(S.SRC_CHAINS)} source chains (tag {S.src_tag_bits()} bits)")
    except Exception as e:
        rep.err("C5", f"failed to read the off-chain circuit parameters: {e}")

    for field, lo, hi, dflt, desc in (
            ("auth_expiry_height", 2, 1 << 32, 86400,
             "blocks; y's default authorization = x's current height + N"),
            ("xout_grind_max", 1, 4096, 64, "attempts; retry cap for slot collisions by changing ts")):
        bad, missing = [], []
        for n in ALL_CONFIGS:
            p = ((cfgs.get(n) or {}).get("params") or {})
            if field not in p:
                missing.append(n)
                continue
            try:
                v = int(p[field])
            except (TypeError, ValueError):
                bad.append(f"{n}={p[field]!r}(not an integer)")
                continue
            if not (lo <= v <= hi):
                bad.append(f"{n}={v}(must be {lo}..{hi})")
        if missing:
            rep.err("C7", f"params.{field} is not written explicitly: {', '.join(missing)}"
                          f" (the code default is {dflt}, but only an explicit value can be checked here; {desc})")
        if bad:
            rep.err("C7", f"invalid params.{field} values: {'; '.join(bad)}")
        if not missing and not bad:
            rep.note("C7", f"params.{field} is valid in all {len(ALL_CONFIGS)} configs"
                           f" ({lo}..{hi}; {desc})")

    for old in ("auth_expiry_window", "auth_expiry_max_window"):
        hit = [n for n in ALL_CONFIGS
               if old in ((cfgs.get(n) or {}).get("params") or {})]
        if hit:
            rep.err("C7", f"deprecated param params.{old} still appears in {', '.join(hit)} -- "
                          f"use params.auth_expiry_height everywhere; mixing them makes y's default and x's cap diverge")
        else:
            rep.note("C7", f"no leftover deprecated param {old}")

    _decl_kf = str(tee.get("sim_keyfile") or os.path.join("tee", "data", "sim_key.json"))
    _diff = []
    for n in ALL_CONFIGS:
        p = ((cfgs.get(n) or {}).get("params") or {})
        if "tee_sim_keyfile" in p and str(p["tee_sim_keyfile"]) != _decl_kf:
            _diff.append(f"{n}={p['tee_sim_keyfile']}")
    if _diff:
        rep.err("C8", f"node params.tee_sim_keyfile differs from config.tee.json:sim_keyfile"
                      f" ({_decl_kf}): {'; '.join(_diff)} => nodes load different sim keys, so the"
                      f"multisigs cannot verify each other")
    else:
        rep.note("C8", f"sim key path is consistent ({_decl_kf}; A7 validates that file)")


def check_binary_digest(rep):
    import subprocess
    names = ("xchain", "xchain.256", "xchain.384", "xchain.512")
    bins = [p for p in (os.path.join(ROOT, "fabric", "bin", n) for n in names)
            if os.path.isfile(p)]
    if not bins:
        rep.skip("A11", "no fabric/bin/xchain* (nothing to compare)")
        return
    tool = os.path.join(ROOT, "fabric", "tools", "impl_digest.py")
    try:
        proc = subprocess.run([sys.executable, tool, "--root", ROOT],
                              capture_output=True, text=True, timeout=120)
        want = (proc.stdout or "").strip()
    except Exception as e:
        rep.err("A11", f"cannot compute the source impl digest: {e}")
        return
    if not want:
        rep.err("A11", f"the source impl digest is empty: {tool} returned nothing")
        return
    ok_bins = []
    bad = 0
    for p in bins:
        name = os.path.relpath(p, ROOT)
        try:
            got = (subprocess.run([p, "-implversion"], capture_output=True,
                                  text=True, timeout=30).stdout or "").strip()
        except Exception as e:
            rep.err("A11", f"cannot run {name} -implversion: {e}")
            bad += 1
            continue
        if not got:
            rep.err("A11", f"{name} does not answer -implversion (stale build: rebuild with"
                           f" bash fabric/build.sh all)")
            bad += 1
        elif got != want:
            rep.err("A11", f"{name} carries the circuit digest {got}, this source tree is {want}"
                           f" (proofs would be rejected as circuit_id mismatch: rebuild and commit"
                           f" bash fabric/build.sh all)")
            bad += 1
        else:
            ok_bins.append(name)
    if ok_bins and not bad:
        rep.note("A11", f"{len(ok_bins)} fabric binary/binaries match the source circuit digest"
                        f" ({want})")


def check_binary_artifacts(rep):
    import subprocess
    names = ("xchain", "xchain.256", "xchain.384", "xchain.512")
    present = [n for n in names
               if os.path.isfile(os.path.join(ROOT, "fabric", "bin", n))]
    if not present:
        rep.skip("A12", "no fabric/bin/xchain* (the Go engine is optional;"
                        " build it with bash fabric/build.sh all)")
        return
    pick = [("xchain.384", "384"), ("xchain.512", "512")]
    has256 = [n for n in ("xchain", "xchain.256") if n in present]
    if has256:
        pick = [(has256[0], "256")] + pick
    else:
        rep.err("A12", "neither fabric/bin/xchain nor fabric/bin/xchain.256 exists"
                       " (no binary for 256-bit hashes: rebuild with bash fabric/build.sh all)")
    ok = 0
    bad = 0
    for name, width in pick:
        p = os.path.join(ROOT, "fabric", "bin", name)
        rel = os.path.relpath(p, ROOT)
        if not os.path.isfile(p):
            rep.err("A12", f"{rel} is missing, so hash=sha3-{width} cannot start"
                           f" (run.sh selects the binary by width): rebuild with"
                           f" bash fabric/build.sh {width}")
            bad += 1
            continue
        if not os.access(p, os.X_OK):
            rep.err("A12", f"{rel} is not executable (chmod +x {rel})")
            bad += 1
            continue
        try:
            got = (subprocess.run([p, "-hashwidth"], capture_output=True,
                                  text=True, timeout=30).stdout or "").strip()
        except Exception as e:
            rep.err("A12", f"cannot run {rel} -hashwidth: {e}")
            bad += 1
            continue
        if got != width:
            rep.err("A12", f"{rel} reports {got or 'no'}-bit, but the name implies {width}-bit"
                           f" (a binary for another width was copied in?)")
            bad += 1
        else:
            ok += 1
    if ok and not bad:
        rep.note("A12", f"{ok} fabric binaries present, executable, and self-report the right width")


def main() -> int:
    quiet = "--quiet" in sys.argv[1:]
    if not quiet:
        print("=" * 68, flush=True)
        print("pocdemo project-level self-check (public keys + salt/hash-derived values + run mode/ports/circuit shape)",
              flush=True)
        print("=" * 68, flush=True)

    rep = Report(quiet=quiet)
    cfgs = load_configs(rep)
    tee = load_tee_cfg(rep)

    check_pubkeys(rep, cfgs, tee)
    check_endpoints(rep, cfgs)
    check_salt_anchor(rep, cfgs)
    check_runtime(rep, cfgs, tee)
    check_manifest_defaults(rep)
    check_binary_digest(rep)
    check_binary_artifacts(rep)

    if not quiet:
        print("", flush=True)
    if rep.errors:
        print("=" * 68, flush=True)
        print(f"self-check FAILED: {len(rep.errors)} inconsistent item(s)", flush=True)
        for tag, msg in rep.errors:
            print(f"  - [{tag}] {msg}", flush=True)
        print("=" * 68, flush=True)
        return 1
    msg = f"self-check passed ({rep.n_ok} consistent"
    if rep.skips:
        cnt = {}
        for t in rep.skips:
            cnt[t] = cnt.get(t, 0) + 1
        msg += ", " + f"{len(rep.skips)} skipped: " + ", ".join(
            (f"{t}×{c}" if c > 1 else t) for t, c in sorted(cnt.items()))
    print(msg + ")", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
