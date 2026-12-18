import copy
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_DEMO = os.path.dirname(os.path.dirname(_HERE))
sys.path.insert(0, os.path.dirname(_HERE))
os.environ.setdefault("DEMO_CONFIG", os.path.join(_DEMO, "config.x1.json"))

from model import Transaction, TxIn, TxOut, fq_to_hex
from zkcore import step_xaddr as SXA
from zkcore import zkp as Z
from zkcore import zk_export as ZE
from zkcore import zk_binius as ZB

G = bytes.fromhex("ee" * 32)
PUB = bytes([2]) * 33
ut = SXA.build_tree_sparse(
    {0: SXA.utxo_key_of(int(int.from_bytes(G, "big")), 0, 100)}, SXA.DEPTH)
tx = Transaction(inputs=[TxIn(ref_txid=G, index=0, src_chain="x1", pubkey=PUB)],
                 outputs=[TxOut(60, PUB, "x1"), TxOut(40, PUB, "x1")],
                 chain_id="x1", ts=1)
hdr = {"chain_id": "x1", "height": 1, "prev": "00" * 32,
       "txroot": fq_to_hex(SXA.tx_tree_root([SXA.fq_of(tx.txid)])), "ts": 1}
amount_lookup = {("x1", G, 0): 100}
addr_lookup = {("x1", G, 0): PUB}

proof = Z.prove(hdr, [tx], {}, ut, balance_in=100, next_idx_in=1, v=3,
                amount_lookup=amount_lookup, addr_lookup=addr_lookup)
hdr["txroot"] = proof["public_inputs"]["txroot"]
assert Z.verify(proof, hdr), "the baseline did not pass, negative cases are meaningless"
print("[baseline] zkp.prove / zkp.verify passed, mode=%s"
      % (proof.get("snark", {}).get("mode") or "-"))

pk = proof["public_inputs"]
_i_ms = SXA.STATE_NAMES.index("auth_mint_sum")
_i_bs = SXA.STATE_NAMES.index("auth_burn_sum")
zn = [int.from_bytes(bytes.fromhex(h), "little")
      for h in proof["snark"]["zn"]]
assert int(pk["auth_mint_sum"], 16) == zn[_i_ms] == int(pk["auth_mint_total"])
assert int(pk["auth_burn_sum"], 16) == zn[_i_bs] == int(pk["auth_burn_total"])
print("[net] both field pairs come from the circuit zn")

s0 = proof["snark"]
_ma, _ca = ZB.cli_stats_chip(ZE._default_exe(), int(s0["num_steps"]),
                             int(s0.get("n_chips") or 0) or 1)
assert ZB.vk_digest_chip(s0["circuit_id"], int(s0["num_steps"]),
                         _ma, _ca) == s0["vk_digest"], "vk_digest: the two implementations diverged"
print("[digest] the locally recomputed vk_digest matches the Rust proof output")


def run(name, mutate):
    p = copy.deepcopy(proof)
    mutate(p)
    ok = Z.verify(p, hdr)
    print(f"[{name}] ok={ok}")
    return ok is True


cases = []


def _pop(snark, key):
    snark.pop(key, None)


cases.append(("missing circuit_digest", run("missing circuit_digest",
             lambda p: _pop(p["snark"], "circuit_digest"))))
cases.append(("wrong circuit_digest", run("wrong circuit_digest",
             lambda p: p["snark"].__setitem__("circuit_digest", "00" * 32))))
cases.append(("missing vk_digest", run("missing vk_digest",
             lambda p: _pop(p["snark"], "vk_digest"))))
cases.append(("wrong vk_digest", run("wrong vk_digest",
             lambda p: p["snark"].__setitem__("vk_digest", "00" * 32))))
cases.append(("altered auth_mint_sum", run("altered auth_mint_sum",
             lambda p: p["public_inputs"].__setitem__(
                 "auth_mint_sum", fq_to_hex(int(pk["auth_mint_sum"], 16) + 1)))))
chunks = proof["snark"].get("chunks") or []
if chunks:
    cases.append(("altered chunk vk_digest", run("altered chunk vk_digest",
                 lambda p: p["snark"]["chunks"][0].__setitem__("vk_digest", "00" * 32))))
else:
    print("[skip] a single-chunk proof has no chunks; chunk-level digest negatives are covered by chip_neg.py")

bad = [name for name, passed in cases if passed]
print("\nresult: ", "all rejected" if not bad else f"FAIL the following tampering was not rejected: {bad}")
sys.exit(1 if bad else 0)
