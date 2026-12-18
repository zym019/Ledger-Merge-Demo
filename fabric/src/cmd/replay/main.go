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
)
type jIn struct {
	Ref   string `json:"ref"`
	Index uint64 `json:"index"`
	Src   string `json:"src"`
}
type jOut struct {
	Amount uint64 `json:"amount"`
	Addr   string `json:"addr"`
	Dst    string `json:"dst"`
}
type jTx struct {
	ChainID string `json:"chain_id"`
	TxID    string `json:"txid"`
	Ins     []jIn  `json:"in"`
	Outs    []jOut `json:"out"`
}
type utxo struct {
	chain, dst, addr string
	txid             string
	index            uint64
	amount           uint64
	slot             uint64
}
func main() {
	dir := "data/x1"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	chain := filepath.Base(dir)
	var heights []uint64
	ents, err := os.ReadDir(filepath.Join(dir, "header"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read header: %v\n", err)
		os.Exit(2)
	}
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, "h") && strings.HasSuffix(n, ".json") {
			if h, err := strconv.ParseUint(strings.TrimSuffix(n[1:], ".json"), 10, 64); err == nil {
				heights = append(heights, h)
			}
		}
	}
	sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })
	set := map[string]*utxo{}
	var nextSlot uint64
	if imps, err := filepath.Glob(filepath.Join(dir, "ref", "imp_*.json")); err == nil {
		for _, f := range imps {
			b, e := os.ReadFile(f)
			if e != nil {
				continue
			}
			var rec struct {
				Src    string `json:"src"`
				TxID   string `json:"txid"`
				Index  uint64 `json:"index"`
				Amount uint64 `json:"amount"`
				Addr   string `json:"addr"`
				Dst    string `json:"dst"`
			}
			if json.Unmarshal(b, &rec) != nil || rec.Src == "" || rec.TxID == "" {
				continue
			}
			k := rec.Src + "|" + rec.TxID + "|" + strconv.FormatUint(rec.Index, 10)
			if _, dup := set[k]; dup {
				continue
			}
			set[k] = &utxo{chain: rec.Src, dst: rec.Dst, addr: rec.Addr,
				txid: rec.TxID, index: rec.Index, amount: rec.Amount, slot: nextSlot}
			nextSlot++
			fmt.Fprintf(os.Stderr, "  - preload unspent import %s: %s/%s:%d (%d)\n",
				filepath.Base(f), rec.Src, rec.TxID[:12], rec.Index, rec.Amount)
		}
	}
	if refs, err := filepath.Glob(filepath.Join(dir, "ref", "r*_*.json")); err == nil {
		for _, rf := range refs {
			b, e := os.ReadFile(rf)
			if e != nil {
				continue
			}
			var rec struct {
				Src   string `json:"src"`
				TxID  string `json:"txid"`
				Index uint64 `json:"index"`
				SrcTx *jTx   `json:"src_tx"`
			}
			if json.Unmarshal(b, &rec) != nil || rec.SrcTx == nil || int(rec.Index) >= len(rec.SrcTx.Outs) {
				continue
			}
			o := rec.SrcTx.Outs[rec.Index]
			k := rec.Src + "|" + rec.TxID + "|" + strconv.FormatUint(rec.Index, 10)
			if _, dup := set[k]; dup {
				continue
			}
			set[k] = &utxo{chain: rec.Src, dst: o.Dst, addr: o.Addr,
				txid: rec.TxID, index: rec.Index, amount: o.Amount, slot: nextSlot}
			nextSlot++
			fmt.Fprintf(os.Stderr, "  - preload spent import %s: %s/%s:%d (%d)\n",
				filepath.Base(rf), rec.Src, rec.TxID[:12], rec.Index, o.Amount)
		}
	}
	for _, h := range heights {
		files, _ := filepath.Glob(filepath.Join(dir, "data", fmt.Sprintf("tx%d_*.json", h)))
		sort.Slice(files, func(i, j int) bool {
			idx := func(p string) int {
				b := strings.TrimSuffix(filepath.Base(p), ".json")
				v, _ := strconv.Atoi(b[strings.LastIndex(b, "_")+1:])
				return v
			}
			return idx(files[i]) < idx(files[j])
		})
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				fmt.Fprintf(os.Stderr, "read %s: %v\n", f, err)
				os.Exit(1)
			}
			var tx jTx
			if err := json.Unmarshal(raw, &tx); err != nil {
				fmt.Fprintf(os.Stderr, "parse %s: %v\n", f, err)
				os.Exit(1)
			}
			for _, in := range tx.Ins {
				k := in.Src + "|" + in.Ref + "|" + strconv.FormatUint(in.Index, 10)
				delete(set, k)
			}
			for i, o := range tx.Outs {
				if o.Dst != tx.ChainID {
					continue
				}
				k := tx.ChainID + "|" + tx.TxID + "|" + strconv.Itoa(i)
				set[k] = &utxo{chain: tx.ChainID, dst: o.Dst, addr: o.Addr,
					txid: tx.TxID, index: uint64(i), amount: o.Amount, slot: nextSlot}
				nextSlot++
			}
		}
	}
	lines := make([]string, 0, len(set))
	for _, u := range set {
		lines = append(lines, fmt.Sprintf("%s|%s|%d|%d|%s|%s|%d",
			u.chain, u.txid, u.index, u.amount, u.addr, u.dst, u.slot))
	}
	sort.Strings(lines)
	for _, l := range lines {
		fmt.Println(l)
	}
	fmt.Fprintf(os.Stderr, "# %d coins total (Go replayed %d blocks, %s)\n",
		len(lines), len(heights), hex.EncodeToString([]byte(chain)))
}
