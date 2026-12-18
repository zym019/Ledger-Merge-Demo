package chainlogic

import "fabric/headerhash"
import (
	"encoding/binary"
)
const (
	TxidInSlots   = 2
	TxidOutSlots  = 2
	TxidXoutSlots = 1
)
const ChainMax = 8
func ChainElem(s string) (Elem, error) {
	var e Elem
	if len(s) > ChainMax {
		return e, errf("chain_id exceeds %d bytes (the circuit only takes word0): %d bytes %q",
			ChainMax, len(s), s)
	}
	copy(e[:], s)
	return e, nil
}
func U64Elem(v uint64) Elem {
	var e Elem
	binary.LittleEndian.PutUint64(e[0:8], v)
	return e
}
func BytesElem(b []byte) (Elem, error) {
	var e Elem
	if len(b) > ElemBytes {
		return e, errf("element exceeds 32 bytes: %d", len(b))
	}
	copy(e[:], b)
	return e, nil
}
func HashElems(elems []Elem) Elem {
	var buf []byte
	for _, e := range elems {
		buf = append(buf, e[:]...)
	}
	return digest(buf)
}
func Blake3Bytes(b []byte) Elem {
	if len(b) == 0 {
		return HashElems([]Elem{U64Elem(0)})
	}
	elems := make([]Elem, 0, 1+(len(b)+ElemBytes-1)/ElemBytes)
	elems = append(elems, U64Elem(uint64(len(b))))
	for k := 0; k < len(b); k += ElemBytes {
		end := k + ElemBytes
		if end > len(b) {
			end = len(b)
		}
		var e Elem
		copy(e[:], b[k:end])
		elems = append(elems, e)
	}
	return HashElems(elems)
}
type AuthPayload struct {
	Op           string
	Chain        string
	Amount       uint64
	ExpiryHeight uint64
	Nonce        []byte
}
func AuthHash(p *AuthPayload) (Elem, error) {
	var zero Elem
	if p == nil {
		return zero, nil
	}
	opCode := uint64(0)
	switch lower(p.Op) {
	case "mint":
		opCode = 1
	case "burn", "redeem":
		opCode = 2
	}
	ch, err := ChainElem(p.Chain)
	if err != nil {
		return zero, err
	}
	nonce, err := BytesElem(p.Nonce)
	if err != nil {
		return zero, err
	}
	return HashElems([]Elem{U64Elem(opCode), ch, U64Elem(p.Amount),
		U64Elem(p.ExpiryHeight), nonce}), nil
}
func AuthElems(p *AuthPayload) ([5]Elem, error) {
	var out [5]Elem
	if p == nil {
		return out, nil
	}
	opCode := uint64(0)
	switch lower(p.Op) {
	case "mint":
		opCode = 1
	case "burn", "redeem":
		opCode = 2
	}
	ch, err := ChainElem(p.Chain)
	if err != nil {
		return out, err
	}
	nonce, err := BytesElem(p.Nonce)
	if err != nil {
		return out, err
	}
	out[0] = U64Elem(opCode)
	out[1] = ch
	out[2] = U64Elem(p.Amount)
	out[3] = U64Elem(p.ExpiryHeight)
	out[4] = nonce
	return out, nil
}
type TxIn struct {
	Ref   [headerhash.Size]byte
	Index uint64
	Src   string
}
type TxOut struct {
	Amount uint64
	Addr   []byte
	Dst    string
}
func TxID(chainID string, ins []TxIn, outs []TxOut, auth *AuthPayload,
	ts uint64) (Elem, error) {
	elems, err := TxIDElems(chainID, ins, outs, auth, ts)
	if err != nil {
		return Elem{}, err
	}
	return HashElems(elems), nil
}
func TxIDElems(chainID string, ins []TxIn, outs []TxOut, auth *AuthPayload,
	ts uint64) ([]Elem, error) {
	var zero Elem
	chain, err := ChainElem(chainID)
	if err != nil {
		return nil, err
	}
	var loc, xout []TxOut
	for _, o := range outs {
		if o.Dst == chainID {
			loc = append(loc, o)
		} else {
			xout = append(xout, o)
		}
	}
	if len(ins) > TxidInSlots || len(loc) > TxidOutSlots || len(xout) > TxidXoutSlots {
		return nil, errf("tx shape out of bounds: in=%d/local out=%d/cross out=%d (slots %d/%d/%d)",
			len(ins), len(loc), len(xout), TxidInSlots, TxidOutSlots, TxidXoutSlots)
	}
	elems := []Elem{chain, U64Elem(uint64(len(ins))), U64Elem(uint64(len(outs)))}
	for j := 0; j < TxidInSlots; j++ {
		if j < len(ins) {
			src, err := ChainElem(ins[j].Src)
			if err != nil {
				return nil, err
			}
			ref, err := BytesElem(ins[j].Ref[:])
			if err != nil {
				return nil, err
			}
			elems = append(elems, ref, U64Elem(ins[j].Index), src)
		} else {
			elems = append(elems, zero, zero, zero)
		}
	}
	put := func(o *TxOut) error {
		if o == nil {
			elems = append(elems, zero, zero, zero)
			return nil
		}
		dst, err := ChainElem(o.Dst)
		if err != nil {
			return err
		}
		elems = append(elems, U64Elem(o.Amount), Blake3Bytes(o.Addr), dst)
		return nil
	}
	for j := 0; j < TxidOutSlots; j++ {
		var o *TxOut
		if j < len(loc) {
			o = &loc[j]
		}
		if err := put(o); err != nil {
			return nil, err
		}
	}
	var xo *TxOut
	if len(xout) > 0 {
		xo = &xout[0]
	}
	if err := put(xo); err != nil {
		return nil, err
	}
	ah, err := AuthHash(auth)
	if err != nil {
		return nil, err
	}
	elems = append(elems, U64Elem(ts), ah)
	return elems, nil
}
func XOutKey(txid [headerhash.Size]byte, dst string) Elem {
	t, _ := BytesElem(txid[:])
	d, _ := ChainElem(dst)
	return HashElems([]Elem{t, d})
}
