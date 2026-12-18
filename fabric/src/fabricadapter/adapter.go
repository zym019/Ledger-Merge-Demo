package fabricadapter
import (
	"bytes"
	"errors"
	"fabric/headerhash"
)
type BlockHeader struct {
	ChainID      string
	Number       uint64
	PreviousHash []byte
	DataHash     []byte
	Timestamp    int64
}
type Variant = headerhash.Variant
var ErrDataHashMismatch = errors.New("block data hash does not match header.DataHash")
func HeaderHash(h BlockHeader, v Variant) ([headerhash.Size]byte, error) {
	return headerhash.HeaderHash(h.ChainID, h.Number,
		pad32(h.PreviousHash), pad32(h.DataHash), h.Timestamp, v)
}
func DataHash(txids [][]byte, depth int, v Variant) ([headerhash.Size]byte, error) {
	return headerhash.TxRoot(txids, depth, v)
}
func VerifyDataHash(txids [][]byte, h BlockHeader, depth int, v Variant) error {
	got, err := DataHash(txids, depth, v)
	if err != nil {
		return err
	}
	if !bytes.Equal(got[:], pad32(h.DataHash)) {
		return ErrDataHashMismatch
	}
	return nil
}
func pad32(b []byte) []byte {
	if len(b) == headerhash.Size {
		return b
	}
	out := make([]byte, headerhash.Size)
	if len(b) > headerhash.Size {
		copy(out, b[len(b)-headerhash.Size:])
		return out
	}
	copy(out[headerhash.Size-len(b):], b)
	return out
}
