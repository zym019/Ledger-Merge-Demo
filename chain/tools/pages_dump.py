#!/usr/bin/env python3
import base64
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
DEMO = os.path.dirname(CHAIN_DIR)
sys.path.insert(0, CHAIN_DIR)

from enclave_core import seal_state, unseal_state
from pagestore import PageStore


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    port, chain, meas_hex = sys.argv[1], sys.argv[2], sys.argv[3]
    meas = bytes.fromhex(meas_hex)

    url = f"http://127.0.0.1:{port}/state_snapshot?chain={chain}"
    with urllib.request.urlopen(url, timeout=60) as r:
        resp = json.loads(r.read())
    if not resp.get("ok"):
        print("export failed: ", resp.get("error"))
        return 3
    blob = base64.b64decode(resp["snapshot"])
    obj = json.loads(unseal_state(blob, meas).decode())
    if int(obj.get("v") or 0) != 3:
        print(f"the snapshot is not v3 (v={obj.get('v')})")
        return 4

    pages = obj.get("pages") or {}
    height = int(obj.get("cursor_height") or 0)
    ps = PageStore(os.path.join(DEMO, "data", "pages", chain),
                   lambda b: seal_state(b, meas),
                   lambda b: unseal_state(b, meas),
                   height=height)
    for h, rec in pages.items():
        ps.put_node(h, rec, height=height)
    print(f"port={port} {chain}: {len(pages)} pages -> {ps.root} "
          f"(height={height}, root={obj.get('root')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
