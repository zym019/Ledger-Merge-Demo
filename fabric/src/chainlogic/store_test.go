package chainlogic
import (
	"bytes"
	"os"
	"testing"
)
func TestStoreRoundTrip(t *testing.T) {
	dir, _ := os.MkdirTemp("", "ldb-*")
	defer os.RemoveAll(dir)
	s, err := OpenStore(dir + "/leveldb")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.PutBlockImmutable(0, []byte("blob-h0")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutBlockImmutable(0, []byte("overwrite")); err == nil {
		t.Fatal("duplicate write at the same height was not rejected")
	}
	got, _ := s.GetBlock(0)
	if !bytes.Equal(got, []byte("blob-h0")) {
		t.Fatalf("read back mismatch: %q", got)
	}
	txid := bytes.Repeat([]byte{0xab}, 32)
	if err := s.PutUTXO(txid, 0, []byte("utxo")); err != nil {
		t.Fatal(err)
	}
	n := 0
	s.ListUTXO(func(k, v []byte) error { n++; return nil })
	if n != 1 {
		t.Fatalf("UTXO count %d != 1", n)
	}
	if err := s.DelUTXO(txid, 0); err != nil {
		t.Fatal(err)
	}
	n = 0
	s.ListUTXO(func(k, v []byte) error { n++; return nil })
	if n != 0 {
		t.Fatal("still iterated after deletion")
	}
	if err := s.PutExternal("deadbeef", []byte("proof")); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.GetExternal("deadbeef"); !bytes.Equal(b, []byte("proof")) {
		t.Fatal("external dependency read back mismatch")
	}
}
func TestStorePersist(t *testing.T) {
	dir, _ := os.MkdirTemp("", "ldb2-*")
	defer os.RemoveAll(dir)
	s, _ := OpenStore(dir + "/leveldb")
	s.PutBlockImmutable(7, []byte("h7"))
	s.SetMeta("height", []byte{0, 0, 0, 0, 0, 0, 0, 7})
	s.Close()
	s2, err := OpenStore(dir + "/leveldb")
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if b, _ := s2.GetBlock(7); !bytes.Equal(b, []byte("h7")) {
		t.Fatal("data lost after reopening")
	}
	if m, _ := s2.Meta("height"); len(m) != 8 {
		t.Fatal("meta was not persisted")
	}
}
func TestWriteBlockAtomic(t *testing.T) {
	dir, _ := os.MkdirTemp("", "ldb3-*")
	defer os.RemoveAll(dir)
	s, err := OpenStore(dir + "/keydb")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old := bytes.Repeat([]byte{0x11}, 32)
	s.PutUTXO(old, 0, []byte("spent"))
	nw := bytes.Repeat([]byte{0x22}, 32)
	w := BlockWrite{
		Height: 0,
		Blob:   []byte(`{"header":{"height":0},"txs":[]}`),
		Put:    map[string][]byte{string(UTXOKey(nw, 0)): []byte("fresh")},
		Del:    [][]byte{UTXOKey(old, 0)},
	}
	if err := s.WriteBlockAtomic(w); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.GetBlock(0); b == nil {
		t.Fatal("block was not written")
	}
	if m, _ := s.Meta("height"); len(m) != 8 || m[7] != 0 {
		t.Fatalf("meta/height not in sync: %v", m)
	}
	var got []string
	s.ListUTXO(func(k, v []byte) error { got = append(got, string(v)); return nil })
	if len(got) != 1 || got[0] != "fresh" {
		t.Fatalf("UTXO set mismatch: %v", got)
	}
	bad := BlockWrite{Height: 0, Blob: []byte(`{}`),
		Put: map[string][]byte{string(UTXOKey(bytes.Repeat([]byte{0x33}, 32), 0)): []byte("nope")}}
	if err := s.WriteBlockAtomic(bad); err == nil {
		t.Fatal("duplicate write at the same height was not rejected")
	}
	got = nil
	s.ListUTXO(func(k, v []byte) error { got = append(got, string(v)); return nil })
	if len(got) != 1 || got[0] != "fresh" {
		t.Fatalf("a failed atomic write polluted the UTXO set: %v", got)
	}
}
