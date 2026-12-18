package chainlogic

import "fabric/headerhash"
func BuildHeader(chain string, prev *Header, txids [][headerhash.Size]byte, ts uint64) (Header, error) {
	var h Header
	h.ChainID = chain
	h.TS = ts
	if prev == nil {
		h.Height = 0
		h.Prev = [headerhash.Size]byte{}
	} else {
		h.Height = prev.Height + 1
		h.Prev = prev.Hash
	}
	root, err := TxRootOf(txids, 16)
	if err != nil {
		return h, err
	}
	h.TxRoot = root
	got, err := headerhash.HeaderHash(h.ChainID, h.Height, h.Prev[:], h.TxRoot[:], int64(h.TS), HashVariant())
	if err != nil {
		return h, err
	}
	h.Hash = got
	if err := VerifyHeader(prev, &h); err != nil {
		return h, errf("self-produced block header is invalid: %v", err)
	}
	return h, nil
}
func ViewKey(chainID string, ref [headerhash.Size]byte, index uint64) string {
	return chainID + "|" + hexHash(ref) + "|" + u64s(index)
}
func ApplyTxToView(tx *Tx, view View, nextSlot *uint64) error {
	for i := range tx.Ins {
		in := &tx.Ins[i]
		delete(view, ViewKey(in.Src, in.Ref, in.Index))
	}
	for i, o := range tx.Outs {
		if o.Dst != tx.ChainID {
			continue
		}
		u := &UTXO{ChainID: tx.ChainID, TxID: tx.TxID, Index: uint64(i),
			Amount: o.Amount, Addr: o.Addr, Dst: o.Dst, Slot: *nextSlot}
		view[u.Key()] = u
		*nextSlot++
	}
	return nil
}
