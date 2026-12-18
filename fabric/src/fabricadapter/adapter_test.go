package fabricadapter
import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"fabric/headerhash"
)
func txids(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		b := make([]byte, 32)
		for j := range b {
			b[j] = byte(i*31 + j*7 + 1)
		}
		out[i] = b
	}
	return out
}
func TestHeaderHashMatchesCore(t *testing.T) {
	h := BlockHeader{
		ChainID:      "x1",
		Number:       7,
		PreviousHash: make([]byte, 32),
		DataHash:     make([]byte, 32),
		Timestamp:    1794849186,
	}
	h.PreviousHash[31] = 0xab
	h.DataHash[0] = 0x35
	got, err := HeaderHash(h, headerhash.Blake3)
	if err != nil {
		t.Fatal(err)
	}
	want, err := headerhash.HeaderHash("x1", 7, h.PreviousHash, h.DataHash, 1794849186,
		headerhash.Blake3)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("adapter and headerhash disagree:\n %s\n %s",
			hex.EncodeToString(got[:]), hex.EncodeToString(want[:]))
	}
	t.Log("header hash =", hex.EncodeToString(got[:]))
}
func TestVerifyDataHash(t *testing.T) {
	ids := txids(5)
	root, err := DataHash(ids, headerhash.DefaultDepth, headerhash.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	h := BlockHeader{
		ChainID:      "x1",
		Number:       0,
		PreviousHash: nil,
		DataHash:     root[:],
		Timestamp:    1,
	}
	if err := VerifyDataHash(ids, h, headerhash.DefaultDepth, headerhash.SHA256); err != nil {
		t.Fatalf("the positive case must pass: %v", err)
	}
	bad := txids(5)
	bad[2] = append([]byte(nil), bad[2]...)
	bad[2][0] ^= 0xff
	if err := VerifyDataHash(bad, h, headerhash.DefaultDepth, headerhash.SHA256); !errors.Is(err, ErrDataHashMismatch) {
		t.Fatalf("a changed tx must yield ErrDataHashMismatch, got %v", err)
	}
	h2 := h
	h2.DataHash = append([]byte(nil), root[:]...)
	h2.DataHash[0] ^= 0x01
	if err := VerifyDataHash(ids, h2, headerhash.DefaultDepth, headerhash.SHA256); !errors.Is(err, ErrDataHashMismatch) {
		t.Fatalf("a changed root must yield ErrDataHashMismatch, got %v", err)
	}
	if err := VerifyDataHash(nil, h, headerhash.DefaultDepth, headerhash.SHA256); !errors.Is(err, headerhash.ErrEmptyBlock) {
		t.Fatalf("an empty block must yield ErrEmptyBlock, got %v", err)
	}
}
func TestPad32(t *testing.T) {
	if !bytes.Equal(pad32(nil), make([]byte, 32)) {
		t.Fatal("nil must be padded to 32 zero bytes")
	}
	if !bytes.Equal(pad32([]byte{1, 2}), append(make([]byte, 30), 1, 2)) {
		t.Fatal("a short value must be right-aligned with zeros")
	}
	full := make([]byte, 32)
	full[3] = 9
	if !bytes.Equal(pad32(full), full) {
		t.Fatal("32 bytes must be returned as is")
	}
}
