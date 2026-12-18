package main

import "fabric/headerhash"
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"fabric/chainlogic"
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
type jAuthPayload struct {
	Op           string `json:"op"`
	Chain        string `json:"chain_id"`
	ChainAlt     string `json:"chain"`
	Amount       uint64 `json:"amount"`
	ExpiryHeight uint64 `json:"expiry_height"`
	Nonce        string `json:"nonce"`
}
type jAuth struct {
	Payload *jAuthPayload `json:"payload"`
}
type jTx struct {
	ChainID string `json:"chain_id"`
	TS      uint64 `json:"ts"`
	TxID    string `json:"txid"`
	Ins     []jIn  `json:"in"`
	Outs    []jOut `json:"out"`
	Auth    *jAuth `json:"auth"`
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
	files, _ := filepath.Glob(filepath.Join(dir, "data", "tx*.json"))
	sort.Strings(files)
	bad, ok := 0, 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", f, err)
			os.Exit(1)
		}
		var j jTx
		if err := json.Unmarshal(raw, &j); err != nil {
			fmt.Fprintf(os.Stderr, "parse %s: %v\n", f, err)
			os.Exit(1)
		}
		ins := make([]chainlogic.TxIn, 0, len(j.Ins))
		for _, i := range j.Ins {
			var ref [headerhash.Size]byte
			b, err := hex.DecodeString(i.Ref)
			if err != nil || len(b) != 32 {
				fmt.Fprintf(os.Stderr, "%s: ref is not 32B hex\n", f)
				os.Exit(1)
			}
			copy(ref[:], b)
			ins = append(ins, chainlogic.TxIn{Ref: ref, Index: i.Index, Src: i.Src})
		}
		outs := make([]chainlogic.TxOut, 0, len(j.Outs))
		for _, o := range j.Outs {
			ab, err := addrBytes(o.Addr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s: address %q: %v\n", f, o.Addr, err)
				os.Exit(1)
			}
			outs = append(outs, chainlogic.TxOut{Amount: o.Amount, Addr: ab, Dst: o.Dst})
		}
		var auth *chainlogic.AuthPayload
		if j.Auth != nil && j.Auth.Payload != nil {
			p := j.Auth.Payload
			ch := p.Chain
			if ch == "" {
				ch = p.ChainAlt
			}
			nb, _ := hex.DecodeString(p.Nonce)
			auth = &chainlogic.AuthPayload{Op: p.Op, Chain: ch, Amount: p.Amount,
				ExpiryHeight: p.ExpiryHeight, Nonce: nb}
		}
		got, err := chainlogic.TxID(j.ChainID, ins, outs, auth, j.TS)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			os.Exit(1)
		}
		if hex.EncodeToString(got[:]) != j.TxID {
			bad++
			fmt.Printf("✗ %-22s got %x… want %s…\n", filepath.Base(f),
				got[:8], j.TxID[:16])
		} else {
			ok++
		}
	}
	fmt.Printf("\nresult: %d match / %d mismatch (of %d)\n", ok, bad, len(files))
	if bad > 0 {
		os.Exit(1)
	}
}
