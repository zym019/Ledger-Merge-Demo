package blockfmt
import (
	"bytes"
	"encoding/hex"
	"testing"
	"fabric/headerhash"
)
var golden = []struct {
	chain  string
	height uint64
	prev   string
	txroot string
	ts     uint64
	hash   string
}{
	{"x1", 0,
		"0000000000000000000000000000000000000000000000000000000000000000",
		"c8ed92d65f09144a29252545072e471f631741cd20d9c978169edaa2ae328212",
		1794929481,
		"960fda55616f0d2e65d1a5c3b685482dfb831c3ff2a7960207a7391c74e9167a"},
	{"x1", 1,
		"960fda55616f0d2e65d1a5c3b685482dfb831c3ff2a7960207a7391c74e9167a",
		"ef4450e10e98ce0218fb5e4d89c702b57b5401daa9142c4cc5b3dc6012eed489",
		1794929485,
		"6dcb3901cf617eeac0b6a37c412d24a30296e8724bba6e0200167fcfbd33b3e3"},
	{"x1", 2,
		"6dcb3901cf617eeac0b6a37c412d24a30296e8724bba6e0200167fcfbd33b3e3",
		"88cd273cf2e03f1b7545053d22b52c37b3031dedaa7a8cabf2bfbaf90f6be4bf",
		1794929489,
		"08494b8639bf48d83f1a2152e0eddebc3163904f505bb3b94ef425a335c86515"},
	{"x1", 7,
		"31448ccd543d7bd63c05f925b22a4922abfd129a9d9bc29689abeee11fcefaa8",
		"56d44a16b846274b3ace275a5ab69a552b8e916d276abfdde832679b2611f639",
		1794929510,
		"ae99b01bbdf429b21e5ced81c9e7b3d951688f4d7b6e3ab9319c612f2c06136b"},
}
func mk(t *testing.T, c *Compact, prev, txroot string) {
	t.Helper()
	p, err := hex.DecodeString(prev)
	if err != nil {
		t.Fatalf("prev hex: %v", err)
	}
	x, err := hex.DecodeString(txroot)
	if err != nil {
		t.Fatalf("txroot hex: %v", err)
	}
	copy(c.Prev[:], p)
	copy(c.TxRoot[:], x)
}
func TestHeaderHashMatchesPythonChain(t *testing.T) {
	for _, g := range golden {
		var c Compact
		c.ChainID, c.Height, c.TS = g.chain, g.height, g.ts
		mk(t, &c, g.prev, g.txroot)
		got, err := c.HeaderHash(headerhash.Blake3)
		if err != nil {
			t.Fatalf("h%d hash: %v", g.height, err)
		}
		if hex.EncodeToString(got[:]) != g.hash {
			t.Fatalf("h%d header hash mismatch: got %x want %s", g.height, got, g.hash)
		}
	}
}
func TestEncodeDecodeRoundTrip(t *testing.T) {
	for _, g := range golden {
		var c Compact
		c.ChainID, c.Height, c.TS = g.chain, g.height, g.ts
		mk(t, &c, g.prev, g.txroot)
		b, err := c.Encode()
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if len(b) != CompactLen {
			t.Fatalf("fixed length must be %d, got %d", CompactLen, len(b))
		}
		back, err := Decode(b)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if back != c {
			t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", back, c)
		}
		h2, _ := back.HeaderHash(headerhash.Blake3)
		if hex.EncodeToString(h2[:]) != g.hash {
			t.Fatalf("h%d hash changed after a round trip", g.height)
		}
	}
}
func TestCompactLayout(t *testing.T) {
	c := Compact{ChainID: "x1", Height: 1, TS: 0x0102030405060708}
	b, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b[0:8], []byte{'x', '1', 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("the chain slot must be left-aligned and zero-padded on the right, got %x", b[0:8])
	}
	if !bytes.Equal(b[8:16], []byte{1, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("height must be little-endian u64, got %x", b[8:16])
	}
	if !bytes.Equal(b[80:88], []byte{8, 7, 6, 5, 4, 3, 2, 1}) {
		t.Fatalf("ts must be little-endian u64, got %x", b[80:88])
	}
}
func TestErrors(t *testing.T) {
	if _, err := (Compact{ChainID: "abcdefghi"}).Encode(); err == nil {
		t.Error("a chain_id longer than 8 bytes must be rejected")
	}
	if _, err := Decode(make([]byte, CompactLen-1)); err == nil {
		t.Error("a short length must be rejected (not zero-padded)")
	}
	if _, err := Decode(make([]byte, CompactLen+1)); err == nil {
		t.Error("an overlong length must be rejected (not truncated)")
	}
	b := make([]byte, CompactLen)
	copy(b, []byte{'x', 0, '1'})
	if _, err := Decode(b); err == nil {
		t.Error("a chain_id with 0x00 in the middle must be rejected")
	}
}
