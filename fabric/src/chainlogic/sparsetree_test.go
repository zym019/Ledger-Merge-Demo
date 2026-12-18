package chainlogic
import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
)
type sparseCase struct {
	Name   string            `json:"name"`
	Depth  int               `json:"depth"`
	Leaves map[string]string `json:"leaves"`
	Root   string            `json:"root"`
	Paths  map[string]struct {
		Sibs []string `json:"sibs"`
		Bits []uint64 `json:"bits"`
	} `json:"paths"`
}
func mustElem(t *testing.T, s string) Elem {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("invalid element (needs 64 hex): %q", s)
	}
	var e Elem
	copy(e[:], b)
	return e
}
func hexOf(e Elem) string { return hex.EncodeToString(e[:]) }
func parseSlot(t *testing.T, s string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatalf("invalid slot: %q", s)
	}
	return n
}
type baselineFile struct {
	Trees []sparseCase `json:"trees"`
	Keys  struct {
		SrcChains  []string `json:"src_chains"`
		KBits      int      `json:"k_bits"`
		XOutTag    int      `json:"xout_tag"`
		AuthTag    int      `json:"auth_tag"`
		TxID       string   `json:"txid"`
		XOutKey    string   `json:"xout_key"`
		UTXOKey    string   `json:"utxo_key"`
		AuthHash   string   `json:"auth_hash"`
		KDEPTH     int      `json:"kdepth"`
		SlotOfX1   uint64   `json:"slot_of_x1"`
		SlotOfX2   uint64   `json:"slot_of_x2"`
		XOutSlot   uint64   `json:"xout_slot"`
		AuthSlot   uint64   `json:"auth_slot"`
		UTXOSlotEx uint64   `json:"utxo_slot_expect"`
	} `json:"keys"`
}
func loadBaseline(t *testing.T) baselineFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/sparse_baseline.json")
	if err != nil {
		t.Fatalf("reading the baseline failed (testdata/sparse_baseline.json is missing): %v", err)
	}
	var b baselineFile
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatalf("baseline parse failed: %v", err)
	}
	if len(b.Trees) == 0 {
		t.Fatal("baseline is empty")
	}
	return b
}
func loadSparseBaseline(t *testing.T) []sparseCase { return loadBaseline(t).Trees }
func leavesOf(t *testing.T, c sparseCase) map[uint64]Elem {
	t.Helper()
	leaves := make(map[uint64]Elem, len(c.Leaves))
	for k, v := range c.Leaves {
		leaves[parseSlot(t, k)] = mustElem(t, v)
	}
	return leaves
}
func TestSparseTreeMatchesPython(t *testing.T) {
	for _, c := range loadSparseBaseline(t) {
		t.Run(c.Name, func(t *testing.T) {
			tree := NewSparseTree(leavesOf(t, c), c.Depth)
			root := tree.Root()
			if got, want := hexOf(root), c.Root; got != want {
				t.Fatalf("root mismatch:\n  go = %s\n  py = %s", got, want)
			}
			for slotStr, want := range c.Paths {
				slot := parseSlot(t, slotStr)
				sibs, bits := tree.Path(slot)
				if len(sibs) != len(want.Sibs) {
					t.Fatalf("slot %d: level count %d != %d", slot, len(sibs), len(want.Sibs))
				}
				for d := 0; d < len(sibs); d++ {
					if got := hexOf(sibs[d]); got != want.Sibs[d] {
						t.Fatalf("slot %d level %d sibling mismatch:\n  go = %s\n  py = %s",
							slot, d, got, want.Sibs[d])
					}
					if bits[d] != want.Bits[d] {
						t.Fatalf("slot %d level %d path bit %d != %d",
							slot, d, bits[d], want.Bits[d])
					}
				}
			}
		})
	}
}
func TestSparseTreeInsert(t *testing.T) {
	cs := loadSparseBaseline(t)
	var base *sparseCase
	for i := range cs {
		if cs[i].Name == "utxotree" {
			base = &cs[i]
			break
		}
	}
	if base == nil {
		t.Skip("no utxotree in the baseline")
	}
	before := NewSparseTree(leavesOf(t, *base), base.Depth)
	rootBefore := hexOf(before.Root())
	after := before.Clone()
	after.Set(7, mustElem(t, "7777777777777777777777777777777777777777777777777777777777777777"))
	if hexOf(after.Root()) == rootBefore {
		t.Fatal("root unchanged after inserting a leaf -- the ancestor cache was not invalidated")
	}
	if hexOf(before.Root()) != rootBefore {
		t.Fatal("clone corrupted the original: its root changed")
	}
	after.Delete(7)
	if got := hexOf(after.Root()); got != rootBefore {
		t.Fatalf("root did not return to the original value after deleting a leaf:\n  got  = %s\n  want = %s", got, rootBefore)
	}
}
func TestZKKeys(t *testing.T) {
	b := loadBaseline(t)
	k := b.Keys
	if len(k.SrcChains) == 0 {
		t.Skip("no keys section in the baseline")
	}
	cs := ZKChainSet{Chains: k.SrcChains}
	if got := cs.SrcTagBits(); got != k.KBits {
		t.Fatalf("SrcTagBits %d != %d", got, k.KBits)
	}
	if got := cs.XOutTag(); got != k.XOutTag {
		t.Fatalf("XOutTag %d != %d", got, k.XOutTag)
	}
	if got := cs.AuthTag(); got != k.AuthTag {
		t.Fatalf("AuthTag %d != %d", got, k.AuthTag)
	}
	bTx := mustElem(t, k.TxID)
	var txid [32]byte
	copy(txid[:], bTx[:])
	xk, err := XOutKeyOf(txid, "x2")
	if err != nil {
		t.Fatalf("XOutKeyOf:%v", err)
	}
	if got := hexOf(xk); got != k.XOutKey {
		t.Fatalf("xout key mismatch:\n  go = %s\n  py = %s", got, k.XOutKey)
	}
	if got := hexOf(UTXOKeyOf(txid, 3, 1000)); got != k.UTXOKey {
		t.Fatalf("utxo key mismatch:\n  go = %s\n  py = %s", got, k.UTXOKey)
	}
	s1, err := cs.SlotOf(xk, "x1", k.KDEPTH)
	if err != nil {
		t.Fatalf("SlotOf x1:%v", err)
	}
	if s1 != k.SlotOfX1 {
		t.Fatalf("slot_of(x1) %d != %d", s1, k.SlotOfX1)
	}
	s2, err := cs.SlotOf(xk, "x2", k.KDEPTH)
	if err != nil {
		t.Fatalf("SlotOf x2:%v", err)
	}
	if s2 != k.SlotOfX2 {
		t.Fatalf("slot_of(x2) %d != %d", s2, k.SlotOfX2)
	}
	if got := cs.XOutSlot(xk, k.KDEPTH); got != k.XOutSlot {
		t.Fatalf("xout_slot %d != %d", got, k.XOutSlot)
	}
	ah := mustElem(t, k.AuthHash)
	if got := cs.AuthSlot(ah, k.KDEPTH); got != k.AuthSlot {
		t.Fatalf("auth_slot %d != %d", got, k.AuthSlot)
	}
	if s1 == s2 {
		t.Fatal("the same key maps to the same slot under two src values -- the tag is not applied")
	}
	inner := k.KDEPTH - k.KBits
	mask := uint64(1)<<uint(inner) - 1
	if s1&mask != s2&mask {
		t.Fatalf("in-partition offset differs: %x vs %x", s1&mask, s2&mask)
	}
}
