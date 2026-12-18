package headerhash
import (
	"encoding/hex"
	"testing"
)
func mustB(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}
func TestSPVVectors(t *testing.T) {
	prev := mustB(t, "11"+repeat("11", 31))
	rootY := mustB(t, repeat("22", 32))
	yHead, err := YBlockHeaderHash("y", 7, prev, rootY, 1700000000, Blake3)
	if err != nil {
		t.Fatal(err)
	}
	assertHex(t, "y_head_hash", yHead[:], "4280b2c1cf4b9b4b111bdfd7d5d1dc417c99d4c51564672ab7a1e27ed51e2002")
	yDig, err := YBlockDigest("demo/y-block/v1", "y", 7, prev, rootY, 1700000000, Blake3)
	if err != nil {
		t.Fatal(err)
	}
	assertHex(t, "y_digest", yDig[:], "198ab3383e0c807dc0a85168231bd7259b80689e3a4fd958472c0817bf27ae1a")
	xprev := mustB(t, repeat("33", 32))
	txroot := mustB(t, repeat("44", 32))
	xh, err := HeaderHash("x1", 12, xprev, txroot, 1699999999, Blake3)
	if err != nil {
		t.Fatal(err)
	}
	assertHex(t, "x_head_hash", xh[:], "837723db69dcc1652465afc7910353be23b861e7f641afd67a7da3d0b230ea80")
	leafH, err := YIncludedLeaf("x1", 12, xprev, txroot, repeat("ab", 32), Blake3)
	if err != nil {
		t.Fatal(err)
	}
	assertHex(t, "leaf_hash(mark=32B hex)", leafH[:], "fd896001e721cbd59c7a8cd57f8a9ccc716e76f13aab6563cb084ac694496aaa")
	leafI, err := YIncludedLeaf("x1", 12, xprev, txroot, "3", Blake3)
	if err != nil {
		t.Fatal(err)
	}
	assertHex(t, "leaf_int(mark=3)", leafI[:], "39120f1605844790f96ce71733608e8d332883d35c82c485310630852fc57fef")
}
func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}
func assertHex(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	g := hex.EncodeToString(got)
	if g != want {
		t.Errorf("%s://n  got  %s\n  want %s", name, g, want)
	}
}
