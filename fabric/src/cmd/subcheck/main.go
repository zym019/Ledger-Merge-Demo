package main
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"fabric/yclient"
)
type headerJSON struct {
	ChainID string          `json:"chain_id"`
	Height  uint64          `json:"height"`
	Prev    string          `json:"prev"`
	TxRoot  string          `json:"txroot"`
	TS      uint64          `json:"ts"`
	Mark    json.RawMessage `json:"mark"`
}
func main() {
	dir := "data/x1"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	raw, err := os.ReadFile(filepath.Join(dir, "header", "h1.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var h headerJSON
	if err := json.Unmarshal(raw, &h); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	c := yclient.New("http://127.0.0.1:8400")
	body := yclient.SubmitBody{Header: yclient.SubmitHeader{
		ChainID: h.ChainID, Height: h.Height, Prev: h.Prev,
		TxRoot: h.TxRoot, TS: h.TS, Mark: h.Mark},
		ChainURL: "http://127.0.0.1:8401"}
	resp, err := c.SubmitBlock(body)
	if err != nil {
		fmt.Fprintln(os.Stderr, "submit failed: ", err)
		os.Exit(1)
	}
	fmt.Printf("y response: accepted=%v code=%q reason=%q retryable=%v\n",
		resp.Accepted, resp.Code, resp.Reason, resp.Retryable)
	if resp.Code != "ALREADY_SUBMITTED" {
		fmt.Fprintln(os.Stderr, "expected ALREADY_SUBMITTED (meaning y recognized the header), got something else => the payload shape or header fields are wrong")
		os.Exit(1)
	}
	fmt.Println("submit path works (y recognizes the Go-produced header; an idempotent resubmit returns as expected)")
}
