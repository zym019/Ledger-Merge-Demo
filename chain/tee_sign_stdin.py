#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def main() -> int:
    real_out = sys.stdout
    sys.stdout = sys.stderr
    try:
        req = json.load(sys.stdin)
    except Exception as e:
        print(json.dumps({"ok": False, "error": f"stdin is not valid JSON: {e}"}),
              file=real_out)
        return 2

    cfg_path = req.get("config") or ""
    if not cfg_path or not os.path.isfile(cfg_path):
        print(json.dumps({"ok": False, "error": f"config does not exist: {cfg_path!r}"}),
              file=real_out)
        return 2
    os.environ["DEMO_CONFIG"] = cfg_path

    try:
        import config as C
        import keyfile
        import chain as _chainmod
        from model import (slot_hex, idx_bits, chain_elem, mark_to_fq,
                           txid_elems_of_tx_dict)
        import zkcore.step_xaddr as SXA
        from tee_http import MultisigTEE

        raw = json.load(open(cfg_path, encoding="utf-8"))
        CFG = C.load(cfg_path)
        node = raw.get("node") or {}
        chain_id = req.get("chain_id") or node.get("id")
        header = dict(req["header"])
        txs = list(req.get("txs") or [])
        auth_raw = list(req.get("auth_raw") or [])

        auth_spv = []
        for i, _tx in enumerate(txs):
            q = auth_raw[i] if i < len(auth_raw) else None
            if not q:
                auth_spv.append(None)
                continue
            if not q.get("exists"):
                raise RuntimeError(
                    f"the authorization of tx {i} is not on-chain yet (y exists=false) => retry later")
            try:
                auth_spv.append(_chainmod._auth_spv_from_y(q))
            except Exception as e:
                raise RuntimeError(f"the authorization SPV of tx {i} is unavailable: {e}")

        node_salt = str(node.get("salt") or "")
        bal_salt = 0
        if node_salt:
            bal_salt = slot_hex(keyfile.derive_bal_salt(node_salt))
        state = {"bal_salt": int(bal_salt),
                 "y_pubkey": (raw.get("y") or {}).get("pubkey")}

        cci_mats = list(req.get("cci") or [])
        in_spv, cci_src_txs, cci_y_headers, cci_y_tees = [], [], [], []
        for c in cci_mats:
            hdr = c["x_header"]
            yh = c["yh"] or {}
            if not yh.get("hash"):
                raise RuntimeError(f"CCI {c.get('src')}/{str(c.get('txid'))[:12]} is missing the y header")
            in_spv.append({
                "c": int(chain_elem(c["src"])), "h": int(hdr["height"]),
                "p": slot_hex(hdr["prev"]), "t": slot_hex(hdr["txroot"]),
                "k": mark_to_fq(hdr.get("mark")),
                "h_sib": [slot_hex(x) for x in (c.get("h_sib") or [])],
                "h_bit": [int(b) for b in idx_bits(int(c["y_index"]), SXA.YDEPTH)],
                "tx_sib": [slot_hex(x) for x in (c.get("tx_sib") or [])],
                "tx_bit": [int(b) for b in idx_bits(int(c["tx_index"]), SXA.TXDEPTH)],
                "y_c": int(chain_elem(yh["chain_id"])), "y_h": int(yh["height"]),
                "y_p": slot_hex(yh["prev"]), "y_r": slot_hex(yh["root_y"]),
                "y_t": int(yh["ts"]),
                "ybit_sib": [slot_hex(x) for x in (c.get("tree_y_siblings") or [])],
                "ybit_bit": [int(b) for b in idx_bits(int(yh["height"]), SXA.TREE_Y_DEPTH)],
                "src_elems": txid_elems_of_tx_dict(c["src_tx"]),
            })
            cci_src_txs.append(c["src_tx"])
            cci_y_headers.append(yh)
            cci_y_tees.append(c.get("y_tee"))

        tee_cfg = dict(CFG.get("tee") or {})
        if not tee_cfg:
            raise RuntimeError("the config has no tee section (proof_mode=zk deployments do not use multisig)")
        ypub = (raw.get("y") or {}).get("pubkey")
        if ypub:
            tee_cfg["y_pubkey_hex"] = ypub
        cli = MultisigTEE(tee_cfg)

        yh_need = -1
        for _s in auth_spv:
            if _s and _s.get("y_h") is not None:
                yh_need = max(yh_need, int(_s["y_h"]))
        for _w in in_spv:
            if _w.get("y_h") is not None:
                yh_need = max(yh_need, int(_w["y_h"]))
        y_chain_new = []
        if yh_need >= 0:
            yurl = "http://%s:%s" % ((raw.get("y") or {}).get("host") or "127.0.0.1",
                                     (raw.get("y") or {}).get("port") or 8400)
            try:
                cur = cli.ychain_height(chain_id)
            except Exception as e:
                raise RuntimeError(f"cannot query the TEE for the confirmed y height: {e}")
            if cur is None:
                raise RuntimeError("cannot query the TEE for the confirmed y height (member unreachable)")
            frm = int(cur) + 1
            if yh_need < frm:
                frm = int(cur)
            while yh_need >= frm:
                to = min(yh_need, frm + 4095)
                q = "%s/y_headers?from=%d&to=%d" % (yurl.rstrip("/"), frm, to)
                try:
                    with urllib.request.urlopen(q, timeout=10) as r:
                        rep = json.loads(r.read() or b"{}")
                except Exception as e:
                    raise RuntimeError(f"failed to fetch the y header range from y (h{frm}..h{to}): {e}")
                if not rep.get("ok"):
                    raise RuntimeError(f"failed to fetch the y header range from y (h{frm}..h{to}): {rep}")
                y_chain_new.extend(rep.get("y_headers") or [])
                frm = to + 1

        block_data = {
            "chain_id": chain_id,
            "header": header,
            "txs": txs,
            "state": state,
            "auth_spv": auth_spv,
            "in_spv": (in_spv or None),
            "cci_src_txs": (cci_src_txs or None),
            "y_headers": (cci_y_headers or None),
            "y_tee": (cci_y_tees or None),
            "y_chain_new": (y_chain_new or None),
            "mark": req.get("mark"),
        }

        mark = req.get("mark")
        if cci_y_headers:
            mark = str(cci_y_headers[0]["hash"]).lower()
        for _s in auth_spv:
            if _s and (_s.get("y_header") or {}).get("hash"):
                mark = str(_s["y_header"]["hash"]).lower()

        rep = cli.attest_block(chain_id, int(header["height"]), str(header["prev"]),
                               str(header["txroot"]), mark,
                               block_data=block_data)
        print(json.dumps({"ok": True, "tee": rep}, ensure_ascii=False), file=real_out)
        return 0
    except Exception as e:
        import traceback
        out = {"ok": False, "error": f"{type(e).__name__}: {e}",
               "trace": traceback.format_exc()[-1200:]}
        rr = getattr(e, "refused_reasons", None)
        if rr:
            out["refused_reasons"] = {str(k): str(v)[:300] for k, v in rr.items()}
        out["unreachable"] = getattr(e, "unreachable", None)
        print(json.dumps(out, ensure_ascii=False), file=real_out)
        return 1


if __name__ == "__main__":
    sys.exit(main())
