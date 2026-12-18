package blockfmt
import (
	"encoding/binary"
	"fmt"
	"fabric/headerhash"
)
const (
	OffChain  = 0
	OffHeight = 8
	OffPrev   = 16
	ChainMax = 8
)
type Compact struct {
	ChainID string
	Height  uint64
	Prev    [HashSize]byte
	TxRoot  [HashSize]byte
	TS      uint64
}
func (c Compact) Encode() ([]byte, error) {
	if len(c.ChainID) > ChainMax {
		return nil, fmt.Errorf("chain_id exceeds %d bytes (the circuit only takes word0): %d bytes %q",
			ChainMax, len(c.ChainID), c.ChainID)
	}
	b := make([]byte, CompactLen)
	copy(b[OffChain:], c.ChainID)
	binary.LittleEndian.PutUint64(b[OffHeight:], c.Height)
	copy(b[OffPrev:], c.Prev[:])
	copy(b[OffTxRoot:OffTxRoot+HashSize], c.TxRoot[:])
	binary.LittleEndian.PutUint64(b[OffTS:], c.TS)
	return b, nil
}
func Decode(b []byte) (Compact, error) {
	var c Compact
	if len(b) != CompactLen {
		return c, fmt.Errorf("block header must be %d bytes, got %d", CompactLen, len(b))
	}
	raw := b[OffChain : OffChain+8]
	end := len(raw)
	for end > 0 && raw[end-1] == 0 {
		end--
	}
	for i := 0; i < end; i++ {
		if raw[i] == 0 {
			return c, fmt.Errorf("chain_id contains 0x00 in the middle: %q", string(raw[:end]))
		}
	}
	c.ChainID = string(raw[:end])
	c.Height = binary.LittleEndian.Uint64(b[OffHeight:])
	copy(c.Prev[:], b[OffPrev:OffPrev+HashSize])
	copy(c.TxRoot[:], b[OffTxRoot:OffTxRoot+HashSize])
	c.TS = binary.LittleEndian.Uint64(b[OffTS:])
	return c, nil
}
func (c Compact) Expand160() []byte {
	S := headerhash.Size
	out := make([]byte, headerhash.HeaderLen)
	cid := make([]byte, S)
	copy(cid, c.ChainID)
	copy(out[0:S], cid)
	putU64Slot(out[S:2*S], c.Height)
	copy(out[2*S:3*S], c.Prev[:])
	copy(out[3*S:4*S], c.TxRoot[:])
	putU64Slot(out[4*S:5*S], c.TS)
	return out
}
func putU64Slot(dst []byte, v uint64) {
	binary.LittleEndian.PutUint64(dst[0:8], v)
}
func (c Compact) HeaderHash(v headerhash.Variant) ([headerhash.Size]byte, error) {
	return headerhash.Digest(c.Expand160(), v)
}
