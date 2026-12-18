package main
import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"github.com/gogo/protobuf/proto"
	cb "github.com/hyperledger/fabric-protos-go/common"
	"fabric/headerhash"
)
const (
	chainID = "x1"
	depth   = 16
	variant = headerhash.Blake3
	ts      = int64(1794849186)
	mdChainTS = 5
)
type pathOut struct {
	Index int      `json:"index"`
	Bits  string   `json:"bits"`
	Sibs  []string `json:"sibs"`
}
type caseOut struct {
	Name         string            `json:"name"`
	File         string            `json:"file"`
	Height       uint64            `json:"height"`
	Prev         string            `json:"prev"`
	Txroot       string            `json:"txroot"`
	TS           int64             `json:"ts"`
	Txids        []string          `json:"txids"`
	HeaderHash   map[string]string `json:"header_hash"`
	FabricLinear string            `json:"fabric_linear_datahash"`
	Path         pathOut           `json:"path"`
	BlockBytes   int               `json:"block_bytes"`
}
func mkTxids(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		d := sha256.Sum256([]byte(fmt.Sprintf("fabric/fabric/tx/%d", i)))
		out[i] = d[:]
	}
	return out
}
func buildCase(name string, height uint64, prev []byte, txids [][]byte, index int) (*cb.Block, caseOut, error) {
	txroot, err := headerhash.TxRoot(txids, depth, variant)
	if err != nil {
		return nil, caseOut{}, err
	}
	hdr := &cb.BlockHeader{
		Number:       height,
		PreviousHash: prev,
		DataHash:     txroot[:],
	}
	data := &cb.BlockData{Data: txids}
	chainSlot, err := headerhash.HeaderBytes(chainID, 0, make([]byte, 32), make([]byte, 32), 0)
	if err != nil {
		return nil, caseOut{}, err
	}
	md := make([]byte, 40)
	copy(md[0:32], chainSlot[0:32])
	binary.LittleEndian.PutUint64(md[32:40], uint64(ts))
	blk := &cb.Block{
		Header: hdr,
		Data:   data,
		Metadata: &cb.BlockMetadata{Metadata: [][]byte{
			{0x00},
			{0, 0, 0, 0, 0, 0, 0, 0},
			{0x00},
			{0x00},
			{0x00},
			md,
		}},
	}
	prev32 := prev
	if len(prev32) == 0 {
		prev32 = make([]byte, 32)
	}
	hh := map[string]string{}
	for _, v := range []headerhash.Variant{headerhash.Blake3, headerhash.SHA256, headerhash.SHA3} {
		d, err := headerhash.HeaderHash(chainID, height, prev32, txroot[:], ts, v)
		if err != nil {
			return nil, caseOut{}, err
		}
		hh[string(v)] = hex.EncodeToString(d[:])
	}
	sibs, bits, root, err := headerhash.TxPath(txids, index, depth, variant)
	if err != nil {
		return nil, caseOut{}, err
	}
	if root != txroot {
		return nil, caseOut{}, fmt.Errorf("path root does not match txroot")
	}
	bitStr := make([]byte, len(bits))
	for i, b := range bits {
		bitStr[i] = byte('0' + b)
	}
	sibHex := make([]string, len(sibs))
	for i, s := range sibs {
		sibHex[i] = hex.EncodeToString(s[:])
	}
	flat := []byte{}
	for _, d := range txids {
		flat = append(flat, d...)
	}
	lin := sha256.Sum256(flat)
	txHex := make([]string, len(txids))
	for i, t := range txids {
		txHex[i] = hex.EncodeToString(t)
	}
	return blk, caseOut{
		Name: name, Height: height, Prev: hex.EncodeToString(prev),
		Txroot: hex.EncodeToString(txroot[:]), TS: ts, Txids: txHex,
		HeaderHash: hh, FabricLinear: hex.EncodeToString(lin[:]),
		Path: pathOut{Index: index, Bits: string(bitStr), Sibs: sibHex},
	}, nil
}
func main() {
	outDir := "."
	if len(os.Args) > 1 {
		outDir = os.Args[1]
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	allPrev := make([]byte, 32)
	for i := range allPrev {
		allPrev[i] = 0xab
	}
	specs := []struct {
		name   string
		h      uint64
		prev   []byte
		n      int
		index  int
	}{
		{"genesis", 0, nil, 5, 0},
		{"h7", 7, allPrev, 5, 2},
		{"h8-one", 8, allPrev, 1, 0},
	}
	cases := make([]caseOut, 0, len(specs))
	for _, sp := range specs {
		blk, meta, err := buildCase(sp.name, sp.h, sp.prev, mkTxids(sp.n), sp.index)
		if err != nil {
			fmt.Fprintln(os.Stderr, sp.name, err)
			os.Exit(1)
		}
		raw, err := proto.Marshal(blk)
		if err != nil {
			fmt.Fprintln(os.Stderr, sp.name, "marshal", err)
			os.Exit(1)
		}
		fn := fmt.Sprintf("block_%s.pb", sp.name)
		if err := os.WriteFile(filepath.Join(outDir, fn), raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		meta.File = fn
		meta.BlockBytes = len(raw)
		cases = append(cases, meta)
	}
	doc := map[string]any{
		"chain_id": chainID,
		"depth":    depth,
		"variant":  string(variant),
		"ts":       ts,
		"md_chain_ts_index": mdChainTS,
		"cases":    cases,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "expect.json"), append(b, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, c := range cases {
		fmt.Printf("%-9s %-24s %6dB  header=%s…\n", c.Name, c.File, c.BlockBytes, c.HeaderHash["blake3"][:16])
	}
	fmt.Println("ok:", outDir)
}
