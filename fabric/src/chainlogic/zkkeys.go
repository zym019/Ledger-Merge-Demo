package chainlogic

import "fabric/headerhash"
type ZKChainSet struct {
	Chains []string
}
func (s ZKChainSet) SrcTagBits() int {
	n := len(s.Chains)
	if n < 1 {
		n = 1
	}
	k := 1
	for (1 << k) < n+2 {
		k++
	}
	return k
}
func (s ZKChainSet) XOutTag() int { return len(s.Chains) }
func (s ZKChainSet) AuthTag() int { return len(s.Chains) + 1 }
func (s ZKChainSet) SrcTag(src string) (int, error) {
	for i, name := range s.Chains {
		if name == src {
			return i, nil
		}
	}
	return 0, errf("source chain %q is not in the whitelist %v (adding a chain means changing the circuit and regenerating vk)",
		src, s.Chains)
}
func lowBits(e Elem, bits int) uint64 {
	if bits <= 0 {
		return 0
	}
	if bits > 64 {
		bits = 64
	}
	var v uint64
	for i := 0; i*8 < bits && i < 32; i++ {
		v |= uint64(e[i]) << (8 * i)
	}
	if bits < 64 {
		v &= (uint64(1) << uint(bits)) - 1
	}
	return v
}
func (s ZKChainSet) SlotOf(key Elem, src string, depth int) (uint64, error) {
	tag, err := s.SrcTag(src)
	if err != nil {
		return 0, err
	}
	k := s.SrcTagBits()
	inner := depth - k
	if inner <= 0 {
		return 0, errf("tree depth %d is not enough for tag bits %d", depth, k)
	}
	return uint64(tag)<<uint(inner) | lowBits(key, inner), nil
}
func (s ZKChainSet) XOutSlot(key Elem, depth int) uint64 {
	inner := depth - s.SrcTagBits()
	return uint64(s.XOutTag())<<uint(inner) | lowBits(key, inner)
}
func (s ZKChainSet) AuthSlot(authHash Elem, depth int) uint64 {
	inner := depth - s.SrcTagBits()
	return uint64(s.AuthTag())<<uint(inner) | lowBits(authHash, inner)
}
func XOutKeyOf(txid [headerhash.Size]byte, dst string) (Elem, error) {
	d, err := ChainElem(dst)
	if err != nil {
		return Elem{}, err
	}
	return HashElems([]Elem{txid, d}), nil
}
func UTXOKeyOf(txid [headerhash.Size]byte, index uint64, amount uint64) Elem {
	return HashElems([]Elem{txid, U64Elem(index), U64Elem(amount)})
}
