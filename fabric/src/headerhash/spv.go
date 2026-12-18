package headerhash
import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)
var hexRE = regexp.MustCompile("^[0-9a-fA-F]+$")
func chainSlot(s string) ([]byte, error) {
	b := []byte(s)
	if len(b) > Slot {
		return nil, fmt.Errorf("string exceeds %d bytes: %q", Slot, s)
	}
	slot := make([]byte, Slot)
	copy(slot, b)
	return slot, nil
}
func hexSlot(h string) ([]byte, error) {
	t := strings.TrimPrefix(strings.TrimSpace(h), "0x")
	if t == "" {
		return make([]byte, Slot), nil
	}
	if !hexRE.MatchString(t) || len(t)%2 != 0 {
		return nil, fmt.Errorf("invalid hex field: %q", h)
	}
	b, err := hex.DecodeString(t)
	if err != nil || len(b) > Slot {
		return nil, fmt.Errorf("hex field too long or invalid: %q", h)
	}
	slot := make([]byte, Slot)
	copy(slot, b)
	return slot, nil
}
func markSlot(mark any) ([]byte, error) {
	s := fmt.Sprint(mark)
	if s == "" || s == "<nil>" {
		return make([]byte, Slot), nil
	}
	if len(s) == 64 && hexRE.MatchString(s) {
		return hexSlot(s)
	}
	var u uint64
	if _, err := fmt.Sscanf(s, "%d", &u); err != nil {
		return nil, fmt.Errorf("mark is neither 64-hex nor an integer: %q", s)
	}
	return u64Slot(u), nil
}
func digestSlots(slots [][]byte, v Variant) ([Size]byte, error) {
	buf := make([]byte, 0, Slot*len(slots))
	for _, s := range slots {
		if len(s) != Slot {
			return [Size]byte{}, fmt.Errorf("wrong slot width: %d (expected %d)", len(s), Slot)
		}
		buf = append(buf, s...)
	}
	return Digest(buf, v)
}
func YBlockHeaderHash(chainID string, height uint64, prev, rootY []byte, ts uint64,
	v Variant) ([Size]byte, error) {
	return HeaderHash(chainID, height, prev, rootY, int64(ts), v)
}
func YBlockDigest(domain, chainID string, height uint64, prev, rootY []byte, ts uint64,
	v Variant) ([Size]byte, error) {
	d, err := chainSlot(domain)
	if err != nil {
		return [Size]byte{}, err
	}
	c, err := chainSlot(chainID)
	if err != nil {
		return [Size]byte{}, err
	}
	if len(prev) != Size || len(rootY) != Size {
		return [Size]byte{}, fmt.Errorf("prev/root_y must be %d bytes", Size)
	}
	return digestSlots([][]byte{d, c, u64Slot(height), prev, rootY, u64Slot(ts)}, v)
}
func YIncludedLeaf(chainID string, height uint64, prev, txroot []byte, mark any,
	v Variant) ([Size]byte, error) {
	c, err := chainSlot(chainID)
	if err != nil {
		return [Size]byte{}, err
	}
	m, err := markSlot(mark)
	if err != nil {
		return [Size]byte{}, err
	}
	if len(prev) != Size || len(txroot) != Size {
		return [Size]byte{}, fmt.Errorf("prev/txroot must be %d bytes", Size)
	}
	return digestSlots([][]byte{c, u64Slot(height), prev, txroot, m}, v)
}
func VerifyPathHex(leafHex, rootHex string, sibsHex []string, bits []int,
	v Variant) (bool, error) {
	leafB, err := hex.DecodeString(strings.TrimPrefix(leafHex, "0x"))
	if err != nil || len(leafB) != Size {
		return false, fmt.Errorf("invalid leaf: %q", leafHex)
	}
	rootB, err := hex.DecodeString(strings.TrimPrefix(rootHex, "0x"))
	if err != nil || len(rootB) != Size {
		return false, fmt.Errorf("invalid root: %q", rootHex)
	}
	sibs := make([][Size]byte, 0, len(sibsHex))
	for _, s := range sibsHex {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil || len(b) != Size {
			return false, fmt.Errorf("invalid sibling: %q", s)
		}
		var sb [Size]byte
		copy(sb[:], b)
		sibs = append(sibs, sb)
	}
	var leaf, root [Size]byte
	copy(leaf[:], leafB)
	copy(root[:], rootB)
	return VerifyPath(leaf, sibs, bits, root, v)
}
