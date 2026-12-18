package headerhash
import "fmt"
func TxPath(txids [][]byte, index, depth int, v Variant) (
	sibs [][Size]byte, bits []int, root [Size]byte, err error) {
	if depth <= 0 {
		err = fmt.Errorf("depth must be > 0: %d", depth)
		return
	}
	if len(txids) == 0 {
		err = ErrEmptyBlock
		return
	}
	if len(txids) > (1 << uint(depth)) {
		err = fmt.Errorf("tx count %d exceeds the tree capacity 2^%d", len(txids), depth)
		return
	}
	if index < 0 || index >= len(txids) {
		err = fmt.Errorf("index out of range: %d, of %d txs", index, len(txids))
		return
	}
	zero, err := zeroRoots(depth, v)
	if err != nil {
		return
	}
	leaves := make(map[int][Size]byte, len(txids))
	for i, t := range txids {
		if len(t) != Size {
			err = fmt.Errorf("txid[%d] must be %d bytes, got %d", i, Size, len(t))
			return
		}
		var b [Size]byte
		copy(b[:], t)
		leaves[i] = b
	}
	memo := make(map[[2]int][Size]byte)
	var nodeAt func(level, idx int) ([Size]byte, error)
	nodeAt = func(level, idx int) ([Size]byte, error) {
		k := [2]int{level, idx}
		if r, ok := memo[k]; ok {
			return r, nil
		}
		var r [Size]byte
		if level == 0 {
			if l, ok := leaves[idx]; ok {
				r = l
			}
		} else {
			l, e := nodeAt(level-1, idx<<1)
			if e != nil {
				return [Size]byte{}, e
			}
			rr, e := nodeAt(level-1, (idx<<1)|1)
			if e != nil {
				return [Size]byte{}, e
			}
			if l == zero[level-1] && rr == zero[level-1] {
				r = zero[level]
			} else {
				r, e = node(l, rr, v)
				if e != nil {
					return [Size]byte{}, e
				}
			}
		}
		memo[k] = r
		return r, nil
	}
	for d := 0; d < depth; d++ {
		b := (index >> uint(d)) & 1
		s, e := nodeAt(d, (index>>uint(d))^1)
		if e != nil {
			err = e
			return
		}
		sibs = append(sibs, s)
		bits = append(bits, b)
	}
	root, err = nodeAt(depth, 0)
	return
}
func VerifyPath(leaf [Size]byte, sibs [][Size]byte, bits []int, root [Size]byte,
	v Variant) (bool, error) {
	if len(sibs) != len(bits) {
		return false, fmt.Errorf("sibs and bits length mismatch: %d vs %d", len(sibs), len(bits))
	}
	cur := leaf
	for i, s := range sibs {
		var (
			next [Size]byte
			err  error
		)
		if bits[i] != 0 {
			next, err = node(s, cur, v)
		} else {
			next, err = node(cur, s, v)
		}
		if err != nil {
			return false, err
		}
		cur = next
	}
	return cur == root, nil
}
