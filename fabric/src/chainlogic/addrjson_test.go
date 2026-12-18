package chainlogic
import (
	"bytes"
	"testing"
	"fabric/pybridge"
)
func TestAddrJSON(t *testing.T) {
	pub := make([]byte, 65)
	pub[0] = 0x04
	for i := 1; i < 65; i++ {
		pub[i] = byte(i)
	}
	cases := [][]byte{
		nil,
		{},
		[]byte("bob"),
		[]byte("alice"),
		[]byte("alice~20270204~90"),
		[]byte("zhangsan"),
		pub,
		append([]byte{0x03}, pub[1:]...),
	}
	for _, b := range cases {
		got := addrJSON(b)
		want, err := pybridge.AddrFromBytes(b)
		if err != nil {
			t.Fatalf("pybridge.AddrFromBytes(%q) failed: %v", b, err)
		}
		if got != want {
			t.Errorf("addrJSON(%q) = %q, pybridge = %q (the two paths have drifted)", b, got, want)
		}
	}
}
func TestAddrJSONNotHexForUserID(t *testing.T) {
	if got := addrJSON([]byte("bob")); got != "bob" {
		t.Fatalf(`addrJSON("bob") = %q, must be "bob" (not "626f62")`, got)
	}
	pub := bytes.Repeat([]byte{0x04}, 65)
	if got := addrJSON(pub); len(got) != 130 {
		t.Fatalf("a 65B public key must render as 130 hex chars, got %d", len(got))
	}
	if got := addrJSON(nil); got != "" {
		t.Fatalf("an empty address must render as an empty string, got %q", got)
	}
}
