//go:build width384

package chainlogic

type Elem = [48]byte
const ElemBytes = 48
const HashWidthLabel = "384"
func widthAccepts(s string) bool { return s=="sha3-384" }
