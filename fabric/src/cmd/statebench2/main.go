package main
import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"
	"fabric/chainlogic"
)
type incTree struct {
	depth int
	lv    []map[uint64]chainlogic.Elem
	zero  []chainlogic.Elem
}
func newInc(depth int) *incTree {
	t := &incTree{depth: depth, lv: make([]map[uint64]chainlogic.Elem, depth+1),
		zero: make([]chainlogic.Elem, depth+1)}
	for i := 1; i <= depth; i++ {
		t.zero[i] = chainlogic.HashElems([]chainlogic.Elem{t.zero[i-1], t.zero[i-1]})
	}
	for i := 0; i <= depth; i++ {
		t.lv[i] = map[uint64]chainlogic.Elem{}
	}
	return t
}
func (t *incTree) at(d int, i uint64) chainlogic.Elem {
	if v, ok := t.lv[d][i]; ok {
		return v
	}
	return t.zero[d]
}
func (t *incTree) set(idx uint64, v chainlogic.Elem) {
	t.lv[0][idx] = v
	for d := 0; d < t.depth; d++ {
		i := idx >> uint(d)
		left, right := t.at(d, i&^1), t.at(d, i|1)
		t.lv[d+1][i>>1] = chainlogic.HashElems([]chainlogic.Elem{left, right})
	}
}
func (t *incTree) root() chainlogic.Elem { return t.at(t.depth, 0) }
func main() {
	const n = 1024
	const depth = 64
	uniq := newInc(depth)
	utxo := newInc(depth)
	chain := chainlogic.Elem{1}
	var st [19]chainlogic.Elem
	buf := make([]byte, 19*64)
	t0 := time.Now()
	for i := 0; i < n; i++ {
		var leaf chainlogic.Elem
		binary.LittleEndian.PutUint64(leaf[:8], uint64(i+1))
		uniq.set(uint64(i), leaf)
		utxo.set(uint64(i), chainlogic.HashElems([]chainlogic.Elem{leaf, chain}))
		ur, tr := uniq.root(), utxo.root()
		for j := range st {
			st[j] = chainlogic.Elem{}
		}
		st[0], st[1] = ur, tr
		st[2] = chainlogic.HashElems([]chainlogic.Elem{chain, ur})
		st[3] = chainlogic.HashElems([]chainlogic.Elem{tr, chain})
		st[4] = chainlogic.HashElems([]chainlogic.Elem{ur, tr})
		for j := 0; j < 19; j++ {
			hex.Encode(buf[j*64:(j+1)*64], st[j][:])
		}
	}
	d := time.Since(t0)
	fmt.Printf("1024 states (incremental roots, two trees + 3 hashes/step + hex): %v (%.1f us/step)\n",
		d, float64(d.Microseconds())/1024)
}
