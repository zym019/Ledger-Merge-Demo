package headerhash
import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)
type headerCase struct {
	Name    string            `json:"name"`
	ChainID string            `json:"chain_id"`
	Height  uint64            `json:"height"`
	Prev    string            `json:"prev"`
	Txroot  string            `json:"txroot"`
	TS      int64             `json:"ts"`
	Expect  map[string]string `json:"expect"`
}
type txrootCase struct {
	Name   string            `json:"name"`
	Depth  int               `json:"depth"`
	Txids  []string          `json:"txids"`
	Expect map[string]string `json:"expect"`
}
func vectorsDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file path")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "vectors")
}
func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode failed %q: %v", s, err)
	}
	return b
}
var allVariants = []Variant{Blake3, SHA256, SHA3}
func TestHeaderVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir(t), "header.json"))
	if err != nil {
		t.Fatalf("reading vectors failed: %v", err)
	}
	var f struct {
		Cases []headerCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parsing vectors failed: %v", err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("vectors are empty")
	}
	for _, c := range f.Cases {
		c := c
		for _, v := range allVariants {
			want, ok := c.Expect[string(v)]
			if !ok {
				t.Fatalf("%s: vectors are missing variant %s", c.Name, v)
			}
			got, err := HeaderHash(c.ChainID, c.Height,
				mustHex(t, c.Prev), mustHex(t, c.Txroot), c.TS, v)
			if err != nil {
				t.Fatalf("%s/%s: %v", c.Name, v, err)
			}
			if h := hex.EncodeToString(got[:]); h != want {
				t.Errorf("%s/%s:\n  got  %s\n  want %s", c.Name, v, h, want)
			}
		}
	}
	t.Logf("header vectors: %d cases x %d variants all match", len(f.Cases), len(allVariants))
}
func TestTxRootVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir(t), "txroot.json"))
	if err != nil {
		t.Fatalf("reading vectors failed: %v", err)
	}
	var f struct {
		Cases []txrootCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parsing vectors failed: %v", err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("vectors are empty")
	}
	for _, c := range f.Cases {
		c := c
		txids := make([][]byte, len(c.Txids))
		for i, s := range c.Txids {
			txids[i] = mustHex(t, s)
		}
		for _, v := range allVariants {
			want, ok := c.Expect[string(v)]
			if !ok {
				t.Fatalf("%s: vectors are missing variant %s", c.Name, v)
			}
			got, err := TxRoot(txids, c.Depth, v)
			if err != nil {
				t.Fatalf("%s/%s: %v", c.Name, v, err)
			}
			if h := hex.EncodeToString(got[:]); h != want {
				t.Errorf("%s/%s:\n  got  %s\n  want %s", c.Name, v, h, want)
			}
		}
	}
	t.Logf("txroot vectors: %d cases x %d variants all match", len(f.Cases), len(allVariants))
}
func TestErrors(t *testing.T) {
	z := make([]byte, Size)
	if _, err := HeaderBytes("a"+string(make([]byte, 8)), 0, z, z, 0); err == nil {
		t.Error("a chain_id longer than 8 bytes (the circuit takes word0 only) must be rejected")
	}
	if _, err := HeaderBytes("abcdefgh", 0, z, z, 0); err != nil {
		t.Errorf("an 8-byte chain_id must pass, got %v", err)
	}
	if _, err := HeaderBytes("x1", 0, z[:31], z, 0); err == nil {
		t.Error("a wrong prev length must be rejected")
	}
	if _, err := HeaderBytes("x1", 0, z, z[:31], 0); err == nil {
		t.Error("a wrong txroot length must be rejected")
	}
	if _, err := HeaderBytes("x1", 0, z, z, -1); err == nil {
		t.Error("a negative ts must be rejected")
	}
	if _, err := TxRoot(nil, 0, Blake3); err == nil {
		t.Error("depth=0 must be rejected")
	}
	tooMany := make([][]byte, (1<<2)+1)
	for i := range tooMany {
		tooMany[i] = z
	}
	if _, err := TxRoot(tooMany, 2, Blake3); err == nil {
		t.Error("more txs than 2^depth must be rejected")
	}
	if _, err := TxRoot([][]byte{z[:31]}, 4, Blake3); err == nil {
		t.Error("a wrong txid length must be rejected")
	}
	if _, err := TxRoot(nil, 4, Blake3); !errors.Is(err, ErrEmptyBlock) {
		t.Errorf("an empty list must yield ErrEmptyBlock, got %v", err)
	}
}
func TestZeroRootStable(t *testing.T) {
	for _, v := range allVariants {
		r, err := ZeroRoot(DefaultDepth, v)
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		again, err := ZeroRoot(DefaultDepth, v)
		if err != nil || r != again {
			t.Errorf("%s: the empty subtree root is unstable", v)
		}
		t.Logf("empty subtree root/EMPTY_TX_ROOT[%s] = %s", v, hex.EncodeToString(r[:]))
	}
}
type pathCase struct {
	Name  string   `json:"name"`
	Depth int      `json:"depth"`
	Index int      `json:"index"`
	Txids []string `json:"txids"`
	Expect map[string]struct {
		Sibs []string `json:"sibs"`
		Bits []int    `json:"bits"`
		Root string   `json:"root"`
	} `json:"expect"`
}
func TestPathVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir(t), "path.json"))
	if err != nil {
		t.Fatalf("reading vectors failed: %v", err)
	}
	var f struct {
		Cases []pathCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parsing vectors failed: %v", err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("vectors are empty")
	}
	for _, c := range f.Cases {
		c := c
		txids := make([][]byte, len(c.Txids))
		for i, s := range c.Txids {
			txids[i] = mustHex(t, s)
		}
		for _, v := range allVariants {
			e, ok := c.Expect[string(v)]
			if !ok {
				t.Fatalf("%s: vectors are missing variant %s", c.Name, v)
			}
			sibs, bits, root, err := TxPath(txids, c.Index, c.Depth, v)
			if err != nil {
				t.Fatalf("%s/%s: %v", c.Name, v, err)
			}
			if h := hex.EncodeToString(root[:]); h != e.Root {
				t.Errorf("%s/%s root:\n  got  %s\n  want %s", c.Name, v, h, e.Root)
			}
			if len(sibs) != len(e.Sibs) {
				t.Fatalf("%s/%s sibs length %d != %d", c.Name, v, len(sibs), len(e.Sibs))
			}
			for i := range sibs {
				if h := hex.EncodeToString(sibs[i][:]); h != e.Sibs[i] {
					t.Errorf("%s/%s sibs[%d]:\n  got  %s\n  want %s", c.Name, v, i, h, e.Sibs[i])
				}
			}
			if !slices.Equal(bits, e.Bits) {
				t.Errorf("%s/%s bits:\n  got  %v\n  want %v", c.Name, v, bits, e.Bits)
			}
			var leaf [Size]byte
			copy(leaf[:], txids[c.Index])
			ok2, err := VerifyPath(leaf, sibs, bits, root, v)
			if err != nil || !ok2 {
				t.Errorf("%s/%s: path verification failed err=%v ok=%v", c.Name, v, err, ok2)
			}
			bad := leaf
			bad[0] ^= 0x01
			if ok3, _ := VerifyPath(bad, sibs, bits, root, v); ok3 {
				t.Errorf("%s/%s: still passes after tampering with the leaf", c.Name, v)
			}
		}
	}
	t.Logf("path vectors: %d cases x %d variants all match (including tamper negatives)", len(f.Cases), len(allVariants))
}
