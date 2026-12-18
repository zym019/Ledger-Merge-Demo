package main
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"fabric/blockfmt"
	"fabric/gen/chainpb"
	"fabric/headerhash"
	"fabric/pybridge"
)
type headerJSON struct {
	ChainID string `json:"chain_id"`
	Height  uint64 `json:"height"`
	Prev    string `json:"prev"`
	TxRoot  string `json:"txroot"`
	TS      uint64 `json:"ts"`
	Hash    string `json:"hash"`
}
func mustHash(s, what string) [headerhash.Size]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != headerhash.Size { panic(what+": bad hash") }
	var o [headerhash.Size]byte; copy(o[:], b); return o
}
func must32(s, what string) [32]byte {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		fmt.Fprintf(os.Stderr, "%s is not 32B hex: %q\n", what, s)
		os.Exit(2)
	}
	copy(out[:], b)
	return out
}
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pybridge <data/<chain> directory>")
		os.Exit(2)
	}
	dir := os.Args[1]
	hdrDir, txDir := filepath.Join(dir, "header"), filepath.Join(dir, "data")
	var heights []uint64
	ents, err := os.ReadDir(hdrDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", hdrDir, err)
		os.Exit(2)
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, "h") || !strings.HasSuffix(n, ".json") {
			continue
		}
		h, err := strconv.ParseUint(strings.TrimSuffix(n[1:], ".json"), 10, 64)
		if err == nil {
			heights = append(heights, h)
		}
	}
	sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })
	var nTx int
	for _, h := range heights {
		raw, err := os.ReadFile(filepath.Join(hdrDir, fmt.Sprintf("h%d.json", h)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "read h%d: %v\n", h, err)
			os.Exit(1)
		}
		var hj headerJSON
		if err := json.Unmarshal(raw, &hj); err != nil {
			fmt.Fprintf(os.Stderr, "parse h%d: %v\n", h, err)
			os.Exit(1)
		}
		c := blockfmt.Compact{ChainID: hj.ChainID, Height: hj.Height, TS: hj.TS,
			Prev: mustHash(hj.Prev, "prev"), TxRoot: mustHash(hj.TxRoot, "txroot")}
		files, _ := filepath.Glob(filepath.Join(txDir, fmt.Sprintf("tx%d_*.json", h)))
		sort.Slice(files, func(i, j int) bool {
			idx := func(p string) int {
				base := strings.TrimSuffix(filepath.Base(p), ".json")
				k := strings.LastIndex(base, "_")
				v, _ := strconv.Atoi(base[k+1:])
				return v
			}
			return idx(files[i]) < idx(files[j])
		})
		txs := make([]*chainpb.Tx, 0, len(files))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				fmt.Fprintf(os.Stderr, "read %s: %v\n", f, err)
				os.Exit(1)
			}
			tx, err := pybridge.TxFromJSON(b)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s:%v\n", f, err)
				os.Exit(1)
			}
			txs = append(txs, tx)
		}
		nTx += len(txs)
		blob, err := pybridge.PackBlock(c, txs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "h%d pack: %v\n", h, err)
			os.Exit(1)
		}
		c2, txs2, err := pybridge.UnpackBlock(blob)
		if err != nil {
			fmt.Fprintf(os.Stderr, "h%d unpack: %v\n", h, err)
			os.Exit(1)
		}
		if len(txs2) != len(txs) {
			fmt.Fprintf(os.Stderr, "h%d tx count mismatch: %d vs %d\n", h, len(txs2), len(txs))
			os.Exit(1)
		}
		for i := range txs {
			if hex.EncodeToString(txs[i].Txid) != hex.EncodeToString(txs2[i].Txid) {
				fmt.Fprintf(os.Stderr, "h%d tx %d txid mismatch\n", h, i)
				os.Exit(1)
			}
		}
		root, err := pybridge.TxRootOf(txs2, headerhash.DefaultDepth, headerhash.Blake3)
		if err != nil {
			fmt.Fprintf(os.Stderr, "h%d recompute txroot: %v\n", h, err)
			os.Exit(1)
		}
		if root != c2.TxRoot {
			fmt.Fprintf(os.Stderr, "h%d txroot mismatch: recomputed %x != header %x\n", h, root, c2.TxRoot)
			os.Exit(1)
		}
		hh, err := c2.HeaderHash(headerhash.Blake3)
		if err != nil {
			fmt.Fprintf(os.Stderr, "h%d header hash: %v\n", h, err)
			os.Exit(1)
		}
		if hex.EncodeToString(hh[:]) != hj.Hash {
			fmt.Fprintf(os.Stderr, "h%d header hash mismatch: %x != %s\n", h, hh, hj.Hash)
			os.Exit(1)
		}
		fmt.Printf("h%-3d txs=%-2d bin=%-5dB txroot✓ hash=%s…\n",
			h, len(txs), len(blob), hex.EncodeToString(hh[:])[:16])
	}
	fmt.Printf("\nresult: %d blocks / %d txs -- the binary form is equivalent to Python JSON\n",
		len(heights), nTx)
}
