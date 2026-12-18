package chainlogic
import (
	"math/big"
	"testing"
	"fabric/headerhash"
)
func TestZKCircuitIDAndFingerprint(t *testing.T) {
	p := DefaultZKParams()
	if got, want := p.Fingerprint(), "k62_d64_t16_y12_ty32_n254"; got != want {
		t.Fatalf("params_fingerprint = %q, expected %q", got, want)
	}
	if got, want := p.CircuitID(),
		DefaultZKParams().CircuitID(); got != want {
		t.Fatalf("circuit_id = %q, expected %q (it changes when parameters or the impl digest change)", got, want)
	}
	if p.WithSrcChains(3).CircuitID() == p.CircuitID() {
		t.Fatal("circuit_id unchanged after changing NSrc -- the tag partition count is not in the id")
	}
}
func TestZKCircuitDigest(t *testing.T) {
	p := DefaultZKParams()
	cid := p.CircuitID()
	const want = "13065a070926d762f7eb6ead5c97b31b57278174eec97afe7ce7aa3c0e80920d"
	if got := p.CircuitDigest(cid, 1); got != want {
		t.Fatalf("circuit_digest(cid,1) = %s, expected %s", got, want)
	}
	if p.CircuitDigest(cid, 1) == p.CircuitDigest(cid, 2) {
		t.Fatal("step count is not in circuit_digest")
	}
}
func TestZKVkDigestChip(t *testing.T) {
	p := DefaultZKParams()
	cid := p.CircuitID()
	const want = "e3911bfccd2fd7c954c5f623bd18a3199802fccfb5b9da12eaf78fb73f0e3c58"
	if got := p.VkDigestChip(cid, 1, 0, 162493); got != want {
		t.Fatalf("vk_digest_chip = %s, expected %s", got, want)
	}
	if p.VkDigestChip(cid, 1, 0, 162493) == p.VkDigestChip(cid, 1, 0, 162494) {
		t.Fatal("constraint size is not in vk_digest")
	}
}
func TestZKStateNamesShape(t *testing.T) {
	if len(zkStateNames) != zkZLen {
		t.Fatalf("state name count %d != zkZLen %d", len(zkStateNames), zkZLen)
	}
	if zkStateNames[zkChainAt] != "chain_id" {
		t.Fatalf("zkChainAt points at %q, expected chain_id", zkStateNames[zkChainAt])
	}
	for i, want := range map[int]string{11: "tx_count", 5: "txroot", 16: "prev_height"} {
		if zkStateNames[i] != want {
			t.Fatalf("index %d = %q, expected %q", i, zkStateNames[i], want)
		}
	}
	zr, err := headerhash.ZeroRoot(16, headerhash.Blake3)
	if err != nil {
		t.Fatalf("ZeroRoot:%v", err)
	}
	rev := make([]byte, len(zr))
	for i := range zr {
		rev[len(zr)-1-i] = zr[i]
	}
	if new(big.Int).SetBytes(rev).Cmp(zkEmptyTxRoot) != 0 {
		t.Fatalf("EMPTY_TX_ROOT does not match ZeroRoot(16):\n  constant %x\n  recomputed %x",
			zkEmptyTxRoot, rev)
	}
}
