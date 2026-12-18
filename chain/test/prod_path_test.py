import json, os, sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_DEMO = os.path.dirname(os.path.dirname(_HERE))
sys.path.insert(0, os.path.dirname(_HERE))
os.environ.setdefault("DEMO_CONFIG", os.path.join(_DEMO, "config.x1.json"))

from model import Transaction, TxIn, TxOut, fq_str
import model as M
from zkcore import step_xaddr as SXA
from zkcore import zkp as Z

G = bytes.fromhex("ee" * 32)
PUB = bytes([2]) * 33
ut = SXA.build_tree_sparse({0: SXA.utxo_key_of(int(int.from_bytes(G, "big")), 0, 100)}, SXA.DEPTH)
tx = Transaction(inputs=[TxIn(ref_txid=G, index=0, src_chain="x1", pubkey=PUB)],
                 outputs=[TxOut(60, PUB, "x1"), TxOut(40, PUB, "x1")],
                 chain_id="x1", ts=1)
hdr = {"chain_id": "x1", "height": 1, "prev": "00" * 32,
       "txroot": M.fq_to_hex(SXA.tx_tree_root([SXA.fq_of(tx.txid)])), "ts": 1}
amount_lookup = {("x1", G, 0): 100}
addr_lookup = {("x1", G, 0): PUB}
proof = Z.prove(hdr, [tx], {}, ut, balance_in=100, next_idx_in=1, v=3,
                amount_lookup=amount_lookup, addr_lookup=addr_lookup)
s = proof.get("snark") or {}
print("[prove] backend", proof.get("backend"), "num_steps", s.get("num_steps"),
      "cd", (s.get("circuit_digest") or "")[:12], "vd", (s.get("vk_digest") or "")[:12])
pk = proof["public_inputs"]
hdr["txroot"] = pk["txroot"]
ok = Z.verify(proof, hdr)
print("[verify]", ok)
assert s and s.get("proof_b64"), "snark is missing"
assert ok, "verify returned False"
print("production path zkp.prove / zkp.verify passed")
