package main
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"fabric/headerhash"
)
type headerCase struct {
	Name    string `json:"name"`
	ChainID string `json:"chain_id"`
	Height  uint64 `json:"height"`
	Prev    string `json:"prev"`
	Txroot  string `json:"txroot"`
	TS      int64  `json:"ts"`
}
type txrootCase struct {
	Name  string   `json:"name"`
	Depth int      `json:"depth"`
	Txids []string `json:"txids"`
}
type pathCase struct {
	Name  string   `json:"name"`
	Depth int      `json:"depth"`
	Index int      `json:"index"`
	Txids []string `json:"txids"`
}
func readJSON(path string, v interface{}) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("hex decode failed %q: %v", s, err))
	}
	return b
}
func main() {
	dir := "../vectors"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	variants := []headerhash.Variant{headerhash.Blake3, headerhash.SHA256, headerhash.SHA3}
	var hf struct {
		Cases []headerCase `json:"cases"`
	}
	if err := readJSON(filepath.Join(dir, "header.json"), &hf); err != nil {
		fmt.Fprintln(os.Stderr, "reading header.json failed:", err)
		os.Exit(2)
	}
	for _, c := range hf.Cases {
		for _, v := range variants {
			h, err := headerhash.HeaderHash(c.ChainID, c.Height,
				unhex(c.Prev), unhex(c.Txroot), c.TS, v)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			fmt.Printf("header\t%s\t%s\t%s\n", c.Name, v, hex.EncodeToString(h[:]))
		}
	}
	var tf struct {
		Cases []txrootCase `json:"cases"`
	}
	if err := readJSON(filepath.Join(dir, "txroot.json"), &tf); err != nil {
		fmt.Fprintln(os.Stderr, "reading txroot.json failed:", err)
		os.Exit(2)
	}
	for _, c := range tf.Cases {
		txids := make([][]byte, len(c.Txids))
		for i, s := range c.Txids {
			txids[i] = unhex(s)
		}
		for _, v := range variants {
			r, err := headerhash.TxRoot(txids, c.Depth, v)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			fmt.Printf("txroot\t%s\t%s\t%s\n", c.Name, v, hex.EncodeToString(r[:]))
		}
	}
	var pf struct {
		Cases []pathCase `json:"cases"`
	}
	if err := readJSON(filepath.Join(dir, "path.json"), &pf); err != nil {
		fmt.Fprintln(os.Stderr, "reading path.json failed:", err)
		os.Exit(2)
	}
	for _, c := range pf.Cases {
		txids := make([][]byte, len(c.Txids))
		for i, s := range c.Txids {
			txids[i] = unhex(s)
		}
		for _, v := range variants {
			sibs, bits, root, err := headerhash.TxPath(txids, c.Index, c.Depth, v)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			sh := make([]string, len(sibs))
			for i := range sibs {
				sh[i] = hex.EncodeToString(sibs[i][:])
			}
			var bs strings.Builder
			for _, b := range bits {
				bs.WriteString(strconv.Itoa(b))
			}
			fmt.Printf("path\t%s\t%s\t%s\t%s\t%s\n",
				c.Name, v, hex.EncodeToString(root[:]), strings.Join(sh, ","), bs.String())
		}
	}
}
