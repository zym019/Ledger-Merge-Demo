package main

import "fabric/headerhash"
import (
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
type headerJSON struct {
	ChainID string `json:"chain_id"`
	Height  uint64 `json:"height"`
	Prev    string `json:"prev"`
	TxRoot  string `json:"txroot"`
	TS      uint64 `json:"ts"`
	Hash    string `json:"hash"`
}
type txJSON struct {
	TxID string `json:"txid"`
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
func main() {
	dir := "data/x1"
	if len(os.Args) > 1 {
		dir = os.Args[1]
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
	var bad, nProof, nTee, nCommit int
	for _, h := range hs {
		raw, _ := os.ReadFile(filepath.Join(dir, "header", fmt.Sprintf("h%d.json", h)))
		var hj headerJSON
		if err := json.Unmarshal(raw, &hj); err != nil {
			fmt.Fprintf(os.Stderr, "h%d:%v\n", h, err)
			os.Exit(1)
		}
		pj := filepath.Join(dir, "proof", fmt.Sprintf("h%d.json", h))
		var proofCommit string
		if pb, err := os.ReadFile(pj); err == nil {
			var pv struct {
				BlockHeaderHash string `json:"block_header_hash"`
				Proof           any    `json:"proof"`
				Tee             any    `json:"tee"`
			}
			if err := json.Unmarshal(pb, &pv); err == nil {
				proofCommit = pv.BlockHeaderHash
				if pv.Proof != nil {
					nProof++
				}
				if pv.Tee != nil {
					nTee++
				}
			}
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
		ids := make([][headerhash.Size]byte, 0, len(files))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			var t txJSON
			if err := json.Unmarshal(b, &t); err != nil {
				fmt.Fprintf(os.Stderr, "%s:%v\n", f, err)
				os.Exit(1)
			}
			ids = append(ids, mustHash(t.TxID))
		}
		got, err := chainlogic.BuildHeader(hj.ChainID, prev, ids, hj.TS)
		if err != nil {
			fmt.Printf("FAIL h%d assemble: %v\n", h, err)
			bad++
			continue
		}
		if hex.EncodeToString(got.Hash[:]) != hj.Hash ||
			hex.EncodeToString(got.TxRoot[:]) != hj.TxRoot ||
			got.Height != hj.Height || got.Prev != mustHash(hj.Prev) {
			fmt.Printf("FAIL h%d header mismatch: hash %x != %s / txroot %x != %s\n",
				h, got.Hash, hj.Hash, got.TxRoot, hj.TxRoot)
			bad++
		} else {
			if proofCommit != "" {
				nCommit++
				if proofCommit != hex.EncodeToString(got.Hash[:]) {
					fmt.Printf("FAIL h%d proof-committed header hash does not match Go assembly: %s != %x\n",
						h, proofCommit, got.Hash)
					bad++
				}
			}
			fmt.Printf("✓ h%-2d prev=%s… txroot=%s… hash=%s…\n", h,
				hex.EncodeToString(got.Prev[:])[:12],
				hex.EncodeToString(got.TxRoot[:])[:12],
				hex.EncodeToString(got.Hash[:])[:12])
		}
		prev = &got
	}
	fmt.Printf("\nresult: %d blocks assembled, %d identical to Python, %d failed\n", len(hs), len(hs)-bad, bad)
	fmt.Printf("proof/multisig: %d blocks carry a proof, %d carry tee; %d blocks have a proof commitment bit-identical to the Go header hash\n",
		nProof, nTee, nCommit)
	if bad > 0 {
		os.Exit(1)
	}
}
