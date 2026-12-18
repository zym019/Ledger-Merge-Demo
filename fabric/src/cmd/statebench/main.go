package main
import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"
	"fabric/chainlogic"
)
func main() {
	const n = 1024
	const depth = 64
	uniq := chainlogic.NewSparseTree(map[uint64]chainlogic.Elem{}, depth)
	utxo := chainlogic.NewSparseTree(map[uint64]chainlogic.Elem{}, depth)
	chain := chainlogic.Elem{1}
	var st [19]chainlogic.Elem
	buf := make([]byte, 19*64)
	uniq.Set(0, chainlogic.Elem{9})
	_ = uniq.Root()
	t0 := time.Now()
	for i := 0; i < n; i++ {
		var leaf chainlogic.Elem
		binary.LittleEndian.PutUint64(leaf[:8], uint64(i+1))
		uniq.Set(uint64(i), leaf)
		utxo.Set(uint64(i), chainlogic.HashElems([]chainlogic.Elem{leaf, chain}))
		ur := uniq.Root()
		tr := utxo.Root()
		for j := range st {
			st[j] = chainlogic.Elem{}
		}
		st[0] = ur
		st[1] = tr
		st[2] = chainlogic.HashElems([]chainlogic.Elem{chain, ur})
		st[3] = chainlogic.HashElems([]chainlogic.Elem{tr, chain})
		st[4] = chainlogic.HashElems([]chainlogic.Elem{ur, tr})
		for j := 0; j < 19; j++ {
			hex.Encode(buf[j*64:(j+1)*64], st[j][:])
		}
	}
	d := time.Since(t0)
	fmt.Printf("1024 states (two trees + 3 hashes/step + hex): %v (%.3f ms/step)\n",
		d, float64(d.Microseconds())/1024/1000)
}
