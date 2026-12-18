//go:build !width384 && !width512

package chainlogic

type Elem = [32]byte
const ElemBytes = 32
const HashWidthLabel = "256"
func widthAccepts(s string) bool { return s=="blake3"||s=="sha256"||s=="sha3" }
