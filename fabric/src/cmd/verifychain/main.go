package main
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"fabric/chainlogic"
	"fabric/headerhash"
)
type jHeader struct {
	ChainID string `json:"chain_id"`
	Height  uint64 `json:"height"`
	Prev    string `json:"prev"`
	TxRoot  string `json:"txroot"`
	TS      uint64 `json:"ts"`
	Hash    string `json:"hash"`
}
type jIn struct {
	Ref    string          `json:"ref"`
	Index  uint64          `json:"index"`
	Src    string          `json:"src"`
	Permit json.RawMessage `json:"permit"`
}
type jOut struct {
	Amount uint64 `json:"amount"`
	Addr   string `json:"addr"`
	Dst    string `json:"dst"`
}
type jAuthP struct {
	Op           string `json:"op"`
	Chain        string `json:"chain_id"`
	Amount       uint64 `json:"amount"`
	ExpiryHeight uint64 `json:"expiry_height"`
	Nonce        string `json:"nonce"`
}
type jTx struct {
	ChainID string `json:"chain_id"`
	Remark  string `json:"remark"`
	TS      uint64 `json:"ts"`
	TxID    string `json:"txid"`
	Ins     []jIn  `json:"in"`
	Outs    []jOut `json:"out"`
	Auth    *struct {
		Payload *jAuthP `json:"payload"`
		Auth    *struct {
			Payload *jAuthP `json:"payload"`
		} `json:"auth"`
	} `json:"auth"`
}
func must32(s string) [32]byte {
	var e [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		fmt.Fprintf(os.Stderr, "%q is not 32B hex\n", s)
		os.Exit(2)
	}
	copy(e[:], b)
	return e
}

func mustHash(s string) [headerhash.Size]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != headerhash.Size {
		panic("bad hash hex/width: " + s)
	}
	var o [headerhash.Size]byte
	copy(o[:], b)
	return o
}
func addrBytes(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("empty address")
	}
	if s[0] >= '0' && s[0] <= '9' {
		return hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	}
	return []byte(s), nil
}
func main() {
	dir := "data/x1"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	master := os.Getenv("POC_USER_MASTER")
	if bp := os.Getenv("POC_BLS_PUB"); bp != "" {
		if err := chainlogic.SetBLSMasterPub(bp); err != nil {
			fmt.Fprintln(os.Stderr, "POC_BLS_PUB:", err)
			os.Exit(2)
		}
	}
	if master == "" {
		fmt.Fprintln(os.Stderr, "POC_USER_MASTER is required (the chain master key as a decimal integer, a node-local parameter)")
		os.Exit(2)
	}
	if b, err := os.ReadFile("config.x1.json"); err == nil {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var m map[string]any
		if err := dec.Decode(&m); err == nil {
			if n, ok := m["user_master"].(json.Number); ok {
				master = n.String()
			}
		}
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "header"))
	var hs []uint64
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, "h") && strings.HasSuffix(n, ".json") {
			if h, err := strconv.ParseUint(strings.TrimSuffix(n[1:], ".json"), 10, 64); err == nil {
				hs = append(hs, h)
			}
		}
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
	var prev *chainlogic.Header
	view := chainlogic.View{}
	var nTx, nSkip, badBlocks int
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
			ab, e2 := addrBytes(rec.Addr)
			if e2 != nil {
				continue
			}
			u := &chainlogic.UTXO{ChainID: rec.Src, TxID: mustHash(rec.TxID),
				Index: rec.Index, Amount: rec.Amount, Addr: ab, Dst: rec.Dst}
			if _, dup := view[u.Key()]; dup {
				continue
			}
			view[u.Key()] = u
			fmt.Printf("  - preload unspent import %s: %s/%s:%d (%d)\n",
				filepath.Base(f), rec.Src, rec.TxID[:12], rec.Index, rec.Amount)
		}
	}
	if refs, err := filepath.Glob(filepath.Join(dir, "ref", "r*_*.json")); err == nil {
		for _, rf := range refs {
			b, e := os.ReadFile(rf)
			if e != nil {
				continue
			}
			var r struct {
				Src   string `json:"src"`
				TxID  string `json:"txid"`
				Index uint64 `json:"index"`
				SrcTx *jTx   `json:"src_tx"`
			}
			if json.Unmarshal(b, &r) != nil || r.SrcTx == nil || int(r.Index) >= len(r.SrcTx.Outs) {
				continue
			}
			o := r.SrcTx.Outs[r.Index]
			ab, e2 := addrBytes(o.Addr)
			if e2 != nil {
				continue
			}
			u := &chainlogic.UTXO{ChainID: r.Src, TxID: mustHash(r.TxID),
				Index: r.Index, Amount: o.Amount, Addr: ab, Dst: o.Dst}
			if _, dup := view[u.Key()]; dup {
				continue
			}
			view[u.Key()] = u
			fmt.Printf("  - preload spent import %s: %s/%s:%d (%d)\n",
				filepath.Base(rf), r.Src, r.TxID[:12], r.Index, o.Amount)
		}
	}
	for _, h := range hs {
		raw, _ := os.ReadFile(filepath.Join(dir, "header", fmt.Sprintf("h%d.json", h)))
		var hj jHeader
		if err := json.Unmarshal(raw, &hj); err != nil {
			fmt.Fprintf(os.Stderr, "h%d parse: %v\n", h, err)
			os.Exit(1)
		}
		hd := &chainlogic.Header{ChainID: hj.ChainID, Height: hj.Height,
			Prev: mustHash(hj.Prev), TxRoot: mustHash(hj.TxRoot),
			TS: hj.TS, Hash: mustHash(hj.Hash)}
		if err := chainlogic.VerifyHeader(prev, hd); err != nil {
			badBlocks++
			fmt.Printf("FAIL h%d header chain/hash: %v\n", h, err)
		}
		files, _ := filepath.Glob(filepath.Join(dir, "data", fmt.Sprintf("tx%d_*.json", h)))
		sort.Slice(files, func(i, j int) bool {
			idx := func(p string) int {
				b := strings.TrimSuffix(filepath.Base(p), ".json")
				v, _ := strconv.Atoi(b[strings.LastIndex(b, "_")+1:])
				return v
			}
			return idx(files[i]) < idx(files[j])
		})
		splitTxID := map[string]string{}
		ccoRefs := map[string][]string{}
		for _, f := range files {
			br, _ := os.ReadFile(f)
			var j jTx
			if json.Unmarshal(br, &j) != nil {
				continue
			}
			if pid, ok := strings.CutPrefix(j.Remark, "cco-split:"); ok {
				splitTxID[pid] = j.TxID
			} else if pid, ok := strings.CutPrefix(j.Remark, "cco-out:"); ok {
				for _, in := range j.Ins {
					ccoRefs[pid] = append(ccoRefs[pid], in.Ref)
				}
			}
		}
		paired := func(pid string) bool {
			sp, ok := splitTxID[pid]
			if !ok {
				return false
			}
			for _, r := range ccoRefs[pid] {
				if r == sp {
					return true
				}
			}
			return false
		}
		ids := make([][headerhash.Size]byte, 0, len(files))
		for _, f := range files {
			br, _ := os.ReadFile(f)
			var j jTx
			if err := json.Unmarshal(br, &j); err != nil {
				fmt.Fprintf(os.Stderr, "%s parse: %v\n", f, err)
				os.Exit(1)
			}
			ids = append(ids, mustHash(j.TxID))
			tx := &chainlogic.Tx{ChainID: j.ChainID, Remark: j.Remark, TS: j.TS,
				TxID: mustHash(j.TxID)}
			for _, in := range j.Ins {
				p := chainlogic.TxInFull{TxIn: chainlogic.TxIn{
					Ref: mustHash(in.Ref), Index: in.Index, Src: in.Src}}
				if len(in.Permit) > 0 && string(in.Permit) != "null" {
					if in.Permit[0] == '"' {
						var s string
						_ = json.Unmarshal(in.Permit, &s)
						p.Permit = []byte(s)
					} else {
						p.Permit = in.Permit
					}
				}
				tx.Ins = append(tx.Ins, p)
			}
			for _, o := range j.Outs {
				ab, err := addrBytes(o.Addr)
				if err != nil {
					fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
					os.Exit(1)
				}
				tx.Outs = append(tx.Outs, chainlogic.TxOut{Amount: o.Amount,
					Addr: ab, Dst: o.Dst})
			}
			var ap *jAuthP
			if j.Auth != nil {
				ap = j.Auth.Payload
				if ap == nil && j.Auth.Auth != nil {
					ap = j.Auth.Auth.Payload
				}
			}
			if ap != nil {
				nb, _ := hex.DecodeString(ap.Nonce)
				tx.Auth = &chainlogic.AuthPayload{Op: ap.Op, Chain: ap.Chain,
					Amount: ap.Amount, ExpiryHeight: ap.ExpiryHeight, Nonce: nb}
			}
			nTx++
			if pid, ok := strings.CutPrefix(j.Remark, "cco-split:"); ok && paired(pid) {
				tx.AllowSelfSplit = true
				fmt.Printf("  - h%d %s is a CCO spare-amount self-split (pair %s, the cco in the same block spends its output) => allowed as a pair\n",
					h, filepath.Base(f), pid)
			}
			sk, err := chainlogic.ValidateTx(tx, view, master)
			if err != nil {
				badBlocks++
				fmt.Printf("FAIL h%d %s validation: %v\n", h, filepath.Base(f), err)
			}
			nSkip += len(sk)
			for _, in := range j.Ins {
				delete(view, in.Src+"|"+in.Ref+"|"+strconv.FormatUint(in.Index, 10))
			}
			for i, o := range j.Outs {
				if o.Dst != j.ChainID {
					continue
				}
				ab, _ := addrBytes(o.Addr)
				u := &chainlogic.UTXO{ChainID: j.ChainID, TxID: mustHash(j.TxID),
					Index: uint64(i), Amount: o.Amount, Addr: ab, Dst: o.Dst}
				view[u.Key()] = u
			}
		}
		if len(ids) > 0 {
			root, err := chainlogic.TxRootOf(ids, headerhash.DefaultDepth)
			if err != nil || root != hd.TxRoot {
				badBlocks++
				fmt.Printf("FAIL h%d txroot: %v (recomputed %x != header %x)\n",
					h, err, root, hd.TxRoot)
			}
		}
		prev = hd
	}
	fmt.Printf("\nresult: %d blocks / %d txs; %d failed; %d skipped; %d UTXOs in the final state\n",
		len(hs), nTx, badBlocks, nSkip, len(view))
	if badBlocks > 0 {
		os.Exit(1)
	}
}
