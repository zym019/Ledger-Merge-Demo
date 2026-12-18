package main
import (
	"encoding/hex"
	"fmt"
	"os"
	"fabric/headerhash"
	"fabric/yclient"
)
func main() {
	base := "http://127.0.0.1:8400"
	if len(os.Args) > 1 {
		base = os.Args[1]
	}
	c := yclient.New(base)
	h, err := c.Health()
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthz:", err)
		os.Exit(1)
	}
	fmt.Printf("① /healthz  y_blocks=%d pending=%d chains=%d tree_y=%s…\n",
		h.YBlocks, h.Pending, h.Chains, h.TreeY[:16])
	inc, err := c.Inclusion("x1", 0)
	if err != nil || !inc.Exists {
		fmt.Fprintln(os.Stderr, "inclusion:", err, inc)
		os.Exit(1)
	}
	fmt.Printf("② /inclusion(x1,0)  y_height=%d root_y=%s… sibs=%d ty_root=%s…\n",
		inc.YHeight, inc.IncludedRoot[:16], len(inc.Siblings), inc.TreeYRoot[:16])
	if inc.YHeader == nil {
		fmt.Fprintln(os.Stderr, "inclusion returned no y_header (cannot recompute the hash)")
		os.Exit(1)
	}
	yh := inc.YHeader
	buf, err := headerhash.HeaderBytes(yh.ChainID, yh.Height,
		mustHex(yh.Prev), mustHex(yh.RootY), int64(yh.TS))
	if err != nil {
		fmt.Fprintln(os.Stderr, "build y header: ", err)
		os.Exit(1)
	}
	d, _ := headerhash.Digest(buf, headerhash.Blake3)
	calc := hex.EncodeToString(d[:])
	if calc != yh.Hash {
		fmt.Fprintf(os.Stderr, "y header hash mismatch: local %s... != y reported %s...\n",
			calc[:16], yh.Hash[:16])
		os.Exit(1)
	}
	fmt.Printf("3) local y header hash = %s... (matches what y reports)\n", calc[:16])
	ty, err := c.TreeY(calc)
	if err != nil || !ty.Exists {
		fmt.Fprintf(os.Stderr, "tree_y:%v %+v\n", err, ty)
		os.Exit(1)
	}
	fmt.Printf("4) /tree_y?hash=local hash  y_height=%d root=%s... sibs=%d\n",
		ty.YHeight, ty.TreeYRoot[:16], len(ty.TreeYSiblings))
	a, err := c.Auth("00" + fmt.Sprintf("%062d", 0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "auth:", err)
		os.Exit(1)
	}
	fmt.Printf("5) /auth(nonexistent)  exists=%v status=%q (a missing leaf is a normal response)\n",
		a.Exists, a.Status)
	fmt.Println("\nall y read endpoints work")
}
func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hex parse: ", err)
		os.Exit(1)
	}
	return b
}
