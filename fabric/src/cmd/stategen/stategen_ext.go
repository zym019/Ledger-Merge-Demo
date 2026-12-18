package main
import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"fabric/chainlogic"
)
type Elem = chainlogic.Elem
type incTree struct {
	depth int
	lv    []map[uint64]Elem
	zero  []Elem
}
func newInc(depth int) *incTree {
	t := &incTree{depth: depth, lv: make([]map[uint64]Elem, depth+1),
		zero: make([]Elem, depth+1)}
	for i := 1; i <= depth; i++ {
		t.zero[i] = chainlogic.HashElems([]Elem{t.zero[i-1], t.zero[i-1]})
	}
	for i := 0; i <= depth; i++ {
		t.lv[i] = map[uint64]Elem{}
	}
	return t
}
func (t *incTree) at(d int, i uint64) Elem {
	if v, ok := t.lv[d][i]; ok {
		return v
	}
	return t.zero[d]
}
func (t *incTree) set(idx uint64, v Elem) {
	t.lv[0][idx] = v
	for d := 0; d < t.depth; d++ {
		i := idx >> uint(d)
		t.lv[d+1][i>>1] = chainlogic.HashElems([]Elem{t.at(d, i&^1), t.at(d, i|1)})
	}
}
func (t *incTree) remove(idx uint64) {
	delete(t.lv[0], idx)
	for d := 0; d < t.depth; d++ {
		i := idx >> uint(d)
		t.lv[d+1][i>>1] = chainlogic.HashElems([]Elem{t.at(d, i&^1), t.at(d, i|1)})
	}
}
func (t *incTree) path(slot uint64) []Elem {
	out := make([]Elem, t.depth)
	for d := 0; d < t.depth; d++ {
		out[d] = t.at(d, (slot>>uint(d))^1)
	}
	return out
}
func (t *incTree) root() Elem { return t.at(t.depth, 0) }
func u64Elem(x uint64) Elem {
	var e Elem
	binary.LittleEndian.PutUint64(e[:8], x)
	return e
}
func utxoKey(txid Elem, idx, amt uint64) Elem {
	return chainlogic.HashElems([]Elem{txid, u64Elem(idx), u64Elem(amt)})
}
func xoutKey(txid, dst Elem) Elem { return chainlogic.HashElems([]Elem{txid, dst}) }
func xinKey(ref, chain Elem) Elem { return chainlogic.HashElems([]Elem{ref, chain}) }
type groupSpec struct {
	prefix  string
	fields  []string
	keyFn   func(pre []Elem) Elem
	tree    *incTree
	pres    [][]Elem
	nslots  int
	spend   bool
	slots   []uint64
	slotFn  func(key Elem, pre []Elem) (uint64, error)
	depth   int
	amts    []Elem
	out     map[string]Elem
	extraKey  *Elem
	extraSlot *uint64
}
func fillGroup(g groupSpec) error {
	if len(g.pres) > g.nslots {
		return fmt.Errorf("%s preimage out of bounds: %d > %d", g.prefix, len(g.pres), g.nslots)
	}
	setu := func(k string, v uint64) { g.out[k] = u64Elem(v) }
	setv := func(k string, v Elem) { g.out[k] = v }
	for j := 0; j < g.nslots; j++ {
		if j < len(g.pres) {
			pre := g.pres[j]
			key := g.keyFn(pre)
			var slot uint64
			var err error
			switch {
			case g.slots != nil:
				slot = g.slots[j]
			case g.slotFn != nil:
				slot, err = g.slotFn(key, pre)
				if err != nil {
					return err
				}
			default:
				slot = binary.LittleEndian.Uint64(key[:8]) & ((1 << uint(g.depth)) - 1)
			}
			sibs := g.tree.path(slot)
			setu(fmt.Sprintf("%s_en_%d", g.prefix, j), 1)
			for i, nm := range g.fields {
				if i < len(pre) {
					setv(fmt.Sprintf("%s_%s_%d", g.prefix, nm, j), pre[i])
				}
			}
			setu(fmt.Sprintf("%s_slot_%d", g.prefix, j), slot)
			if g.amts != nil && j < len(g.amts) {
				setv(fmt.Sprintf("%s_amt_%d", g.prefix, j), g.amts[j])
			}
			for d := 0; d < g.depth; d++ {
				setv(fmt.Sprintf("%s_sib_%d_%d", g.prefix, j, d), sibs[d])
			}
			if g.spend {
				g.tree.remove(slot)
			} else {
				g.tree.set(slot, key)
			}
		} else {
			setu(fmt.Sprintf("%s_en_%d", g.prefix, j), 0)
			for _, nm := range g.fields {
				setu(fmt.Sprintf("%s_%s_%d", g.prefix, nm, j), 0)
			}
			setu(fmt.Sprintf("%s_slot_%d", g.prefix, j), 0)
			setu(fmt.Sprintf("%s_amt_%d", g.prefix, j), 0)
			for d := 0; d < g.depth; d++ {
				setu(fmt.Sprintf("%s_sib_%d_%d", g.prefix, j, d), 0)
			}
		}
	}
	if g.extraKey != nil && g.extraSlot != nil {
		sibs := g.tree.path(*g.extraSlot)
		for d := 0; d < g.depth; d++ {
			setv(fmt.Sprintf("%s_sib_0_%d", g.prefix, d), sibs[d])
		}
		g.tree.set(*g.extraSlot, *g.extraKey)
	}
	return nil
}
func mustElem(s string) Elem {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic(fmt.Sprintf("bad hex %q", s))
	}
	var e Elem
	copy(e[:], b)
	return e
}
