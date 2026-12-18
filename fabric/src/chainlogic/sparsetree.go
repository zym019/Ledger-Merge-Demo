package chainlogic
import (
	"sync"

	"fabric/headerhash"
)
type nodeKey struct {
	level int
	idx   uint64
}
type SparseTree struct {
	Depth  int
	Leaves map[uint64]Elem
	nodes  map[nodeKey]Elem
	occ    map[nodeKey]bool
	zero   []Elem
	mu sync.Mutex
}
var (
	zeroRootsMu    sync.Mutex
	zeroRootsCache = map[headerhash.Variant][]Elem{}
)

func zeroChain(depth int) []Elem {
	if depth < 128 {
		depth = 128
	}
	v := HashVariant()
	zeroRootsMu.Lock()
	defer zeroRootsMu.Unlock()
	out, ok := zeroRootsCache[v]
	if !ok || len(out) < depth+1 {
		out = make([]Elem, depth+1)
		for l := 1; l <= depth; l++ {
			out[l] = HashElems([]Elem{out[l-1], out[l-1]})
		}
		zeroRootsCache[v] = out
	}
	return out
}
func compress(a, b Elem) Elem { return HashElems([]Elem{a, b}) }
func NewSparseTree(leaves map[uint64]Elem, depth int) *SparseTree {
	lv := make(map[uint64]Elem, len(leaves))
	occ := make(map[nodeKey]bool, len(leaves)*(depth+1))
	for i, v := range leaves {
		if v == (Elem{}) {
			continue
		}
		lv[i] = v
		for level := 0; level <= depth; level++ {
			occ[nodeKey{level, i >> uint(level)}] = true
		}
	}
	t := &SparseTree{Depth: depth, Leaves: lv, nodes: map[nodeKey]Elem{},
		occ: occ, zero: zeroChain(depth)[:depth+1]}
	return t
}
func (t *SparseTree) Clone() *SparseTree {
	t.mu.Lock()
	defer t.mu.Unlock()
	lv := make(map[uint64]Elem, len(t.Leaves))
	for k, v := range t.Leaves {
		lv[k] = v
	}
	return NewSparseTree(lv, t.Depth)
}
func (t *SparseTree) build(level int, idx uint64) Elem {
	k := nodeKey{level, idx}
	if hit, ok := t.nodes[k]; ok {
		return hit
	}
	var r Elem
	switch {
	case level == 0:
		r = t.Leaves[idx]
	case !t.occ[k]:
		r = t.zero[level]
	default:
		left := t.build(level-1, idx<<1)
		right := t.build(level-1, idx<<1|1)
		z := t.zero[level-1]
		if left == z && right == z {
			r = t.zero[level]
		} else {
			r = compress(left, right)
		}
	}
	t.nodes[k] = r
	return r
}
func (t *SparseTree) LeavesCopy() map[uint64]Elem {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[uint64]Elem, len(t.Leaves))
	for k, v := range t.Leaves {
		out[k] = v
	}
	return out
}
func (t *SparseTree) Root() Elem {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.build(t.Depth, 0)
}
func (t *SparseTree) Path(slot uint64) (sibs []Elem, bits []uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sibs = make([]Elem, t.Depth)
	bits = make([]uint64, t.Depth)
	for d := 0; d < t.Depth; d++ {
		sibs[d] = t.build(d, (slot>>uint(d))^1)
		bits[d] = (slot >> uint(d)) & 1
	}
	return sibs, bits
}
func (t *SparseTree) Set(slot uint64, v Elem) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if v == (Elem{}) {
		t.deleteLocked(slot)
		return
	}
	t.Leaves[slot] = v
	for level := 0; level <= t.Depth; level++ {
		t.occ[nodeKey{level, slot >> uint(level)}] = true
	}
	t.nodes = map[nodeKey]Elem{}
}
func (t *SparseTree) Delete(slot uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.deleteLocked(slot)
}
func (t *SparseTree) deleteLocked(slot uint64) {
	delete(t.Leaves, slot)
	t.nodes = map[nodeKey]Elem{}
}
