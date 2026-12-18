package headerhash
import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/zeebo/blake3"
	"golang.org/x/crypto/sha3"
)
const (
	DefaultDepth = 16
	ChainIDMax = 8
)
type Variant string
const (
	Blake3 Variant = "blake3"
	SHA256 Variant = "sha256"
	SHA3   Variant = "sha3"
	SHA384 Variant = "sha3-384"
	SHA512 Variant = "sha3-512"
)
func Digest(data []byte, v Variant) ([Size]byte, error) {
	var out [Size]byte
	switch v {
	case Blake3:
		d := blake3.Sum256(data); copy(out[:], d[:]); return out, nil
	case SHA256:
		d := sha256.Sum256(data); copy(out[:], d[:]); return out, nil
	case SHA3:
		d := sha3.Sum256(data); copy(out[:], d[:]); return out, nil
	case SHA384:
		d := sha3.Sum384(data); copy(out[:], d[:]); return out, nil
	case SHA512:
		d := sha3.Sum512(data); copy(out[:], d[:]); return out, nil
	default:
		return out, fmt.Errorf("unknown hash variant %q", v)
	}
}
func u64Slot(u uint64) []byte {
	b := make([]byte, Slot)
	binary.LittleEndian.PutUint64(b[0:8], u)
	return b
}
func HeaderBytes(chainID string, height uint64, prev, txroot []byte, ts int64) ([]byte, error) {
	if len(chainID) > ChainIDMax {
		return nil, fmt.Errorf("chain_id exceeds %d bytes (the circuit only takes word0): %d bytes %q",
			ChainIDMax, len(chainID), chainID)
	}
	if len(prev) != Size {
		return nil, fmt.Errorf("prev must be %d bytes, got %d", Size, len(prev))
	}
	if len(txroot) != Size {
		return nil, fmt.Errorf("txroot must be %d bytes, got %d", Size, len(txroot))
	}
	if ts < 0 {
		return nil, fmt.Errorf("ts must be >= 0: %d", ts)
	}
	cid := make([]byte, Slot)
	copy(cid[0:], chainID)
	buf := make([]byte, 0, HeaderLen)
	buf = append(buf, cid...)
	buf = append(buf, u64Slot(height)...)
	buf = append(buf, prev...)
	buf = append(buf, txroot...)
	buf = append(buf, u64Slot(uint64(ts))...)
	return buf, nil
}
func HeaderHash(chainID string, height uint64, prev, txroot []byte, ts int64,
	v Variant) ([Size]byte, error) {
	buf, err := HeaderBytes(chainID, height, prev, txroot, ts)
	if err != nil {
		return [Size]byte{}, err
	}
	return Digest(buf, v)
}
func node(l, r [Size]byte, v Variant) ([Size]byte, error) {
	buf := make([]byte, 0, 2*Size)
	buf = append(buf, l[:]...)
	buf = append(buf, r[:]...)
	return Digest(buf, v)
}
var ErrEmptyBlock = errors.New("empty blocks are not allowed: at least 1 txid")
func zeroRoots(depth int, v Variant) ([][Size]byte, error) {
	zero := make([][Size]byte, depth+1)
	for k := 1; k <= depth; k++ {
		var err error
		zero[k], err = node(zero[k-1], zero[k-1], v)
		if err != nil {
			return nil, err
		}
	}
	return zero, nil
}
func ZeroRoot(depth int, v Variant) ([Size]byte, error) {
	if depth <= 0 {
		return [Size]byte{}, fmt.Errorf("depth must be > 0: %d", depth)
	}
	z, err := zeroRoots(depth, v)
	if err != nil {
		return [Size]byte{}, err
	}
	return z[depth], nil
}
func TxRoot(txids [][]byte, depth int, v Variant) ([Size]byte, error) {
	if depth <= 0 {
		return [Size]byte{}, fmt.Errorf("depth must be > 0: %d", depth)
	}
	if len(txids) == 0 {
		return [Size]byte{}, ErrEmptyBlock
	}
	if len(txids) > (1 << uint(depth)) {
		return [Size]byte{}, fmt.Errorf("tx count %d exceeds the tree capacity 2^%d", len(txids), depth)
	}
	zero, err := zeroRoots(depth, v)
	if err != nil {
		return [Size]byte{}, err
	}
	leaves := make(map[int][Size]byte, len(txids))
	for i, t := range txids {
		if len(t) != Size {
			return [Size]byte{}, fmt.Errorf("txid[%d] must be %d bytes, got %d", i, Size, len(t))
		}
		var b [Size]byte
		copy(b[:], t)
		leaves[i] = b
	}
	var build func(level, idx int) ([Size]byte, error)
	build = func(level, idx int) ([Size]byte, error) {
		if level == 0 {
			if l, ok := leaves[idx]; ok {
				return l, nil
			}
			return [Size]byte{}, nil
		}
		l, err := build(level-1, idx<<1)
		if err != nil {
			return [Size]byte{}, err
		}
		r, err := build(level-1, (idx<<1)|1)
		if err != nil {
			return [Size]byte{}, err
		}
		if l == zero[level-1] && r == zero[level-1] {
			return zero[level], nil
		}
		return node(l, r, v)
	}
	return build(depth, 0)
}
