package chainlogic
import (
	"fabric/blockfmt"
	"fabric/headerhash"
)
type Header struct {
	ChainID string
	Height  uint64
	Prev    [headerhash.Size]byte
	TxRoot  [headerhash.Size]byte
	TS      uint64
	Hash    [headerhash.Size]byte
	Mark    [headerhash.Size]byte
}
func (h Header) Compact() blockfmt.Compact {
	return blockfmt.Compact{ChainID: h.ChainID, Height: h.Height,
		Prev: h.Prev, TxRoot: h.TxRoot, TS: h.TS}
}
func VerifyHeader(prev *Header, h *Header) error {
	if h.ChainID == "" {
		return errf("block header chain_id is empty")
	}
	if prev != nil {
		if h.ChainID != prev.ChainID {
			return errf("chain_id changed: %s -> %s", prev.ChainID, h.ChainID)
		}
		if h.Height != prev.Height+1 {
			return errf("height not contiguous: %d -> %d", prev.Height, h.Height)
		}
		if h.Prev != prev.Hash {
			return errf("prev does not link to the previous block: %x != %x", h.Prev, prev.Hash)
		}
		if h.TS <= prev.TS {
			return errf("block header time not strictly increasing: %d <= %d", h.TS, prev.TS)
		}
	} else if h.Height != 0 {
		return errf("first block height must be 0, got %d", h.Height)
	}
	got, err := headerhash.HeaderHash(h.ChainID, h.Height, h.Prev[:], h.TxRoot[:], int64(h.TS), HashVariant())
	if err != nil {
		return err
	}
	if got != h.Hash {
		return errf("header hash is inconsistent: recomputed %x != declared %x", got, h.Hash)
	}
	return nil
}
func TxRootOf(txids [][headerhash.Size]byte, depth int) ([headerhash.Size]byte, error) {
	ids := make([][]byte, 0, len(txids))
	for i := range txids {
		b := txids[i]
		ids = append(ids, b[:])
	}
	return headerhash.TxRoot(ids, depth, HashVariant())
}
