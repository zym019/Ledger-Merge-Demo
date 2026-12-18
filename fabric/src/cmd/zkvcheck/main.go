package main
import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"fabric/chainlogic"
)
func loadMap(path string) (map[string]any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s parse failed: %w", path, err)
	}
	return m, nil
}
func main() {
	proofPath := flag.String("proof", "", "proof JSON (with backend/public_inputs/snark)")
	headerPath := flag.String("header", "", "block header JSON (chain_id/height/prev/txroot/ts)")
	nChains := flag.Int("chains", 0, "source chain count (0 = default 254)")
	flag.Parse()
	if *proofPath == "" || *headerPath == "" {
		fmt.Fprintln(os.Stderr, "usage: zkvcheck --proof proof.json --header header.json")
		os.Exit(2)
	}
	if err := chainlogic.InitHashFromEnv(); err != nil {
		fmt.Fprintln(os.Stderr, "hash variant init failed: ", err)
		os.Exit(2)
	}
	proof, err := loadMap(*proofPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	hdr, err := loadMap(*headerPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	p := chainlogic.DefaultZKParams()
	if *nChains > 0 {
		p = p.WithSrcChains(*nChains)
	}
	exe := chainlogic.ZKBinary()
	fmt.Fprintf(os.Stderr, "[zkvcheck] circuit_id=%s\nexe=%s\n",
		p.CircuitID(), exe)
	ok := chainlogic.ZKVerify(proof, hdr, p, exe)
	if ok {
		fmt.Println("OK")
		return
	}
	fmt.Println("REJECT")
	os.Exit(1)
}
