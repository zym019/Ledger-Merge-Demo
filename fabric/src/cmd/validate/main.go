package main

import "fabric/headerhash"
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
)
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
	if cfgRaw, err := os.ReadFile("config.x1.json"); err == nil && master == "" {
		dec := json.NewDecoder(bytes.NewReader(cfgRaw))
		dec.UseNumber()
		var cfg map[string]any
		if err := dec.Decode(&cfg); err == nil {
			if n, ok := cfg["user_master"].(json.Number); ok {
				master = n.String()
			}
		}
	}
	if master == "" {
		fmt.Fprintln(os.Stderr, `missing the chain master key: it is a node-local 256-bit decimal integer (config.load() user_master).
  read it from the Python side: python3 -c 'import config as C;print(C.load("config.x1.json")["user_master"])'
  then rerun with POC_USER_MASTER=<decimal>.`)
		os.Exit(2)
	}
	var heights []uint64
	ents, _ := os.ReadDir(filepath.Join(dir, "header"))
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, "h") && strings.HasSuffix(n, ".json") {
			if h, err := strconv.ParseUint(strings.TrimSuffix(n[1:], ".json"), 10, 64); err == nil {
				heights = append(heights, h)
			}
		}
	}
	sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })
	view := chainlogic.View{}
	var nTx, nOK, nBad, nSkip int
	skipKinds := map[string]int{}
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
			raw, _ := os.ReadFile(f)
			var j jTx
			if err := json.Unmarshal(raw, &j); err != nil {
				fmt.Fprintf(os.Stderr, "parse %s: %v\n", f, err)
				os.Exit(1)
			}
			tx := &chainlogic.Tx{ChainID: j.ChainID, Remark: j.Remark, TS: j.TS}
			if b, err := hex.DecodeString(j.TxID); err == nil && len(b) == 32 {
				copy(tx.TxID[:], b)
			}
			for _, in := range j.Ins {
				var ref [headerhash.Size]byte
				if b, err := hex.DecodeString(in.Ref); err == nil && len(b) == 32 {
					copy(ref[:], b)
				}
				p := chainlogic.TxInFull{TxIn: chainlogic.TxIn{Ref: ref, Index: in.Index, Src: in.Src}}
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
					fmt.Fprintf(os.Stderr, "%s: address %q: %v\n", f, o.Addr, err)
					os.Exit(1)
				}
				tx.Outs = append(tx.Outs, chainlogic.TxOut{Amount: o.Amount, Addr: ab, Dst: o.Dst})
			}
			var ap *jAuthP
			if j.Auth != nil {
				ap = j.Auth.Payload
				if ap == nil && j.Auth.Auth != nil {
					ap = j.Auth.Auth.Payload
				}
			}
			if ap != nil {
				p := ap
				nb, _ := hex.DecodeString(p.Nonce)
				tx.Auth = &chainlogic.AuthPayload{Op: p.Op, Chain: p.Chain,
					Amount: p.Amount, ExpiryHeight: p.ExpiryHeight, Nonce: nb}
			}
			nTx++
			skipped, err := chainlogic.ValidateTx(tx, view, master)
			if err != nil {
				nBad++
				fmt.Printf("✗ h%-2d %-16s %v\n", h, filepath.Base(f), err)
			} else {
				nOK++
			}
			for _, s := range skipped {
				nSkip++
				kind := s
				if i := strings.Index(kind, ":"); i > 0 {
					kind = kind[:i]
				}
				skipKinds[kind]++
			}
			for _, in := range j.Ins {
				if in.Src != j.ChainID {
					continue
				}
				delete(view, j.ChainID+"|"+in.Ref+"|"+strconv.FormatUint(in.Index, 10))
			}
			for i, o := range j.Outs {
				if o.Dst != j.ChainID {
					continue
				}
				ab, _ := addrBytes(o.Addr)
				u := &chainlogic.UTXO{ChainID: j.ChainID, Index: uint64(i),
					Amount: o.Amount, Addr: ab, Dst: o.Dst}
				if b, err := hex.DecodeString(j.TxID); err == nil {
					copy(u.TxID[:], b)
				}
				view[u.Key()] = u
			}
		}
	}
	fmt.Printf("\nresult: %d accepted / %d rejected (of %d); %d skipped\n",
		nOK, nBad, nTx, nSkip)
	for k, v := range skipKinds {
		fmt.Printf("   skipped: %s x %d\n", k, v)
	}
	if nBad > 0 {
		os.Exit(1)
	}
}
