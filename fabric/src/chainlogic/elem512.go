//go:build width512

package chainlogic

type Elem = [64]byte
const ElemBytes = 64
const HashWidthLabel = "512"
func widthAccepts(s string) bool { return s=="sha3-512" }
