package chainlogic
import (
	"fmt"
	"os"
	"strings"
	"fabric/headerhash"
)
var hashVariant = headerhash.Blake3
func SetHashVariant(v string) error {
	s := strings.ToLower(strings.TrimSpace(v))
	if s == "" {
		hashVariant = headerhash.Blake3
		return nil
	}
	if widthAccepts(s) {
		hashVariant = headerhash.Variant(s)
		return nil
	}
	return fmt.Errorf("POC_HASH=%q not supported by this %s-bit binary", v, HashWidthLabel)
}
func HashVariant() headerhash.Variant { return hashVariant }
func InitHashFromEnv() error {
	return SetHashVariant(os.Getenv("POC_HASH"))
}
func digest(b []byte) [headerhash.Size]byte {
	d, err := headerhash.Digest(b, hashVariant)
	if err != nil {
		panic(err)
	}
	return d
}
