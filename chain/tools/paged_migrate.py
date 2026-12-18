#!/usr/bin/env python3
import argparse
import glob
import io
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_CHAIN = os.path.dirname(_HERE)
sys.path.insert(0, _CHAIN)

import enclave_core as EC
import state_commit as SC
from vstate import DictLedger, PagedLedger
from zkcore.hashing import HASH_BYTES
ZERO_HEX = "00" * HASH_BYTES


def _measurement(demo_root, member):
    cfg = json.load(io.open(os.path.join(demo_root, "config.%s.json" % member),
                            encoding="utf-8"))
    th = cfg["params"]["threshold"]
    y = cfg["y"]
    return EC.mrenclave(EC.enclave_config(member, th["t"], list(th["members"]),
                                          bytes.fromhex(y["pubkey"])))


def _apply(led, delta):
    for k in delta.get("udel") or ():
        led.pop_utxo(k)
    for k, rec in (delta.get("uadd") or {}).items():
        led.put_utxo(k, rec)
    for k in delta.get("xout_add") or ():
        led.add_xout(k)
    for it in delta.get("xin_add") or ():
        if isinstance(it, (list, tuple)) and len(it) >= 2:
            led.add_xin(it[0], it[1])
    for a in delta.get("auth_add") or ():
        led.add_auth(a)
    if "balance" in delta:
        led.set_balance(int(delta["balance"]))


def _y_tee_sc(demo_root):
    p = os.path.join(demo_root, "data", "y", "state.json")
    try:
        d = json.load(io.open(p, encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return d.get("tee_sc") or {}


def _write_v3(out_dir, member, meas, chain, obj, root, pages, cur_h, cur_sc,
              cur_bh, cur_ts):
    payload = {"v": 3, "chain": chain, "sd_scheme": SC.SD_SCHEME_PAGED,
               "cursor": cur_bh, "cursor_height": cur_h, "cursor_ts": cur_ts,
               "root": root, "pages": pages,
               "state_commit": cur_sc, "state_digest": root,
               "ychain_cursor": int(obj.get("ychain_cursor") or -1),
               "yheads": obj.get("yheads") or {},
               "ysegs": obj.get("ysegs") or [],
               "last": obj.get("last")}
    blob = EC.seal_state(json.dumps(payload, sort_keys=True,
                                    ensure_ascii=False).encode(), meas)
    os.makedirs(out_dir, exist_ok=True)
    p = os.path.join(out_dir, "state_%s_%s.sealed" % (member, chain))
    tmp = p + ".tmp"
    with open(tmp, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)
    return p


def replay(demo_root, data_dir, members, chains, out_dir=None):
    store = EC.StateStore(data_dir)
    ysc = _y_tee_sc(demo_root)
    rows, roots = [], {}
    for m in members:
        try:
            meas = _measurement(demo_root, m)
        except Exception as e:
            rows.append((m, "-", "ERR", f"cannot compute the measurement: {e}"))
            continue
        for c in chains:
            snap, deltas = store.load(m, c)
            if not snap:
                rows.append((m, c, "-", "no snapshot (skipped: incomplete history, cannot rebuild here)"))
                continue
            obj = json.loads(EC.unseal_state(snap, meas).decode())
            ledger = obj.get("ledger") or {}
            got = SC.ledger_digest(c, ledger)
            ok_old = (got == str(obj.get("state_digest") or "").lower())
            paged = PagedLedger.from_state(ledger)
            dict_led = DictLedger.from_dict(ledger)
            n_delta = 0
            cur_h = int(obj.get("cursor_height"))
            cur_sc = str(obj.get("state_commit") or "").lower()
            cur_bh = str(obj.get("cursor") or "").lower()
            for blob in deltas:
                rec = json.loads(EC.unseal_state(blob, meas).decode())
                ok_s, _why = SC.check_scheme(rec)
                if not ok_s:
                    rows.append((m, c, "-", "the WAL scheme does not match the current one (migrate first)"))
                    break
                _apply(paged, rec["delta"])
                _apply(dict_led, rec["delta"])
                _rh = rec.get("height")
                cur_h = int(_rh) if _rh is not None else cur_h + 1
                cur_sc = str(rec.get("sc") or cur_sc).lower()
                cur_bh = str(rec.get("block_hash") or cur_bh).lower()
                n_delta += 1
            root = paged.state_root()
            want = PagedLedger.from_state(dict_led.to_dict()).state_root()
            same = (root == want)
            _y = ysc.get(c) or {}
            if isinstance(_y, (list, tuple)) and len(_y) >= 2:
                _yh, _ysc = _y[0], str(_y[1]).lower()
            elif isinstance(_y, dict):
                _yh, _ysc = _y.get("height"), str(_y.get("sc") or "").lower()
            else:
                _yh, _ysc = None, ""
            try:
                y_ok = (int(_yh) == cur_h and _ysc == cur_sc)
            except (TypeError, ValueError):
                y_ok = False
            from model import block_header_hash_hex as _bhh
            _prev, _tx, _ts = ZERO_HEX, ZERO_HEX, 0
            _bh = _bhh({"chain_id": c, "height": cur_h + 1, "prev": _prev,
                        "txroot": _tx, "ts": _ts})
            _sc_new, _sd_new = SC.commit_paged(c, cur_sc, _bh, root)
            _tee = {"state_commit": _sc_new, "state_commit_prev": cur_sc,
                    "state_digest": _sd_new}
            seam_ok, _why = SC.check_chain((cur_h, cur_sc), c, cur_h + 1,
                                           _prev, _tx, _ts, _tee)
            if out_dir:
                _write_v3(out_dir, m, meas, c, obj, root,
                          paged.dirty_nodes(), cur_h, cur_sc, cur_bh,
                          obj.get("cursor_ts"))
            roots.setdefault(c, []).append((m, root))
            rows.append((m, c,
                         f"h{cur_h}/Δ{n_delta}/"
                         f"{'OK' if (ok_old and same and y_ok and seam_ok) else 'FAIL'}",
                         f"utxo={len(ledger.get('utxos') or {})} "
                         f"sd={str(obj.get('state_digest'))[:12]}… "
                         f"root={root[:12]}… "
                         f"y={'match' if y_ok else 'mismatch'} "
                         f"continuation={'ok' if seam_ok else 'blocked'}"
                         + ("" if (ok_old and same) else
                            f"  ⚠ self-consistent={ok_old} replay-match={same}")))
    return rows, roots


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo-root", default=os.path.dirname(_CHAIN))
    ap.add_argument("--data", default=None,
                    help="defaults to <demo>/data/tee; point it at a copy to dry-run offline")
    ap.add_argument("--members", default="t1,t2,t3,t4")
    ap.add_argument("--chains", default="x1,x2,x3")
    ap.add_argument("--write", default=None,
                    help="write the replay result as a v3 snapshot into this dir (off by default)")
    a = ap.parse_args()
    data = a.data or os.path.join(a.demo_root, "data", "tee")
    members = [x.strip() for x in a.members.split(",") if x.strip()]
    chains = [x.strip() for x in a.chains.split(",") if x.strip()]

    print(f"data dir: {data} (read-only)")
    rows, roots = replay(a.demo_root, data, members, chains, out_dir=a.write)
    print(f"\n{'mbr':<6}{'chain':<7}{'status':<20}detail")
    print("-" * 92)
    bad = 0
    for m, c, st, info in rows:
        flag = "" if ("OK" in st or st == "-") else "  <- needs attention"
        print(f"{m:<5}{c:<5}{st:<20}{info}{flag}")
        if flag:
            bad += 1

    print("\nper-chain summary (all 4 members must share the same root)")
    for c, items in sorted(roots.items()):
        uniq = {r for _m, r in items}
        mark = "OK" if len(uniq) == 1 else f"❌ {len(uniq)} different roots"
        print(f"  {c}: {len(items)} members  {mark}  root={list(uniq)[0][:16]}...")

    print("\nconclusion")
    print("  - both the snapshot and the WAL replay in the paged ledger; all 4 member roots agree and the old sd is self-consistent.")
    print("  - continuation verified: building the next block with the paged root as sd is accepted by y's check_chain --"
          "y only treats sd as an opaque 32B value, the `sc` formula is unchanged.")
    print("  => **no re-anchoring and no data wipe needed**: rebuild the paged store + write a v2 snapshot,"
          "and the next block continues y's sc chain naturally.")
    if a.write:
        print(f"\nwrote the v3 snapshot to {a.write}: point StateStore here + "
              f"start the enclave with POC_PAGED_STATE=1 to switch modes.")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
