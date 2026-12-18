package yclient
import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)
type Client struct {
	Base   string
	HTTP   *http.Client
}
func New(base string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"),
		HTTP: &http.Client{Timeout: 5 * time.Second}}
}
func (c *Client) get(path string, q url.Values) ([]byte, error) {
	u := c.Base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	r, err := c.HTTP.Get(u)
	if err != nil {
		return nil, fmt.Errorf("GET %s:%w", u, err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", u, err)
	}
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s:HTTP %d(%s)", u, r.StatusCode,
			strings.TrimSpace(string(b))[:min(160, len(b))])
	}
	return b, nil
}
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
type Health struct {
	OK         bool   `json:"ok"`
	YBlocks    int    `json:"y_blocks"`
	Pending    int    `json:"pending"`
	TreeY      string `json:"tree_y"`
	Chains     int    `json:"chains"`
	Headers    int    `json:"headers"`
	LastSealed int64  `json:"last_sealed"`
}
func (c *Client) Health() (*Health, error) {
	b, err := c.get("/healthz", nil)
	if err != nil {
		return nil, err
	}
	var h Health
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("parse /healthz: %w", err)
	}
	return &h, nil
}
type YHeader struct {
	ChainID string `json:"chain_id"`
	Height  uint64 `json:"height"`
	Prev    string `json:"prev"`
	RootY   string `json:"root_y"`
	TS      uint64 `json:"ts"`
	Hash    string `json:"hash"`
}
type AuthResp struct {
	Exists         bool     `json:"exists"`
	Status         string   `json:"status"`
	YHeight        uint64   `json:"y_height"`
	Index          uint64   `json:"index"`
	Leaf           string   `json:"leaf"`
	RootY          string   `json:"root_y"`
	Siblings       []string `json:"siblings"`
	Auth           any      `json:"auth"`
	YHeader        *YHeader `json:"y_header"`
	YTee           any      `json:"y_tee"`
	TreeYRoot      string   `json:"tree_y_root"`
	TreeYSiblings  []string `json:"tree_y_siblings"`
}
func (c *Client) Auth(leafHex string) (*AuthResp, error) {
	b, err := c.get("/auth", url.Values{"hash": {leafHex}})
	if err != nil {
		return nil, err
	}
	var a AuthResp
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("parse /auth: %w", err)
	}
	return &a, nil
}
type InclusionResp struct {
	Exists        bool     `json:"exists"`
	YHeight       uint64   `json:"y_height"`
	IncludedRoot  string   `json:"included_root"`
	Index         uint64   `json:"index"`
	Siblings      []string `json:"siblings"`
	HeaderHash    string   `json:"header_hash"`
	Mark          string   `json:"mark"`
	SrcHeader     any      `json:"src_header"`
	YHeader       *YHeader `json:"y_header"`
	YTee          any      `json:"y_tee"`
	TreeYRoot     string   `json:"tree_y_root"`
	TreeYSiblings []string `json:"tree_y_siblings"`
}
func (c *Client) Inclusion(chainID string, height uint64) (*InclusionResp, error) {
	b, err := c.get("/inclusion", url.Values{
		"chain_id": {chainID}, "height": {strconv.FormatUint(height, 10)}})
	if err != nil {
		return nil, err
	}
	var v InclusionResp
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("parse /inclusion: %w", err)
	}
	return &v, nil
}
type TreeYResp struct {
	Exists        bool     `json:"exists"`
	YHeight       uint64   `json:"y_height"`
	Leaf          string   `json:"leaf"`
	TreeYRoot     string   `json:"tree_y_root"`
	TreeYSiblings []string `json:"tree_y_siblings"`
	YHeader       *YHeader `json:"y_header"`
}
func (c *Client) TreeY(headerHashHex string) (*TreeYResp, error) {
	b, err := c.get("/tree_y", url.Values{"hash": {headerHashHex}})
	if err != nil {
		return nil, err
	}
	var v TreeYResp
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("parse /tree_y: %w", err)
	}
	return &v, nil
}
type SubmitResp struct {
	Accepted  bool   `json:"accepted"`
	Reason    string `json:"reason"`
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
}
func (c *Client) SubmitBlock(body any) (*SubmitResp, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("serialize the submit payload: %w", err)
	}
	u := c.Base + "/submit_block"
	r, err := c.HTTP.Post(u, "application/json", strings.NewReader(string(b)))
	if err != nil {
		return nil, fmt.Errorf("POST %s:%w", u, err)
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", u, err)
	}
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("POST %s:HTTP %d(%s)", u, r.StatusCode,
			strings.TrimSpace(string(raw))[:min(200, len(raw))])
	}
	var resp SubmitResp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse submit response: %w", err)
	}
	return &resp, nil
}
type SubmitHeader struct {
	ChainID string `json:"chain_id"`
	Height  uint64 `json:"height"`
	Prev    string `json:"prev"`
	TxRoot  string `json:"txroot"`
	TS      uint64 `json:"ts"`
	Mark    any `json:"mark,omitempty"`
}
type SubmitBody struct {
	Header   SubmitHeader `json:"header"`
	ChainURL string       `json:"chain_url"`
	Proof    any          `json:"proof,omitempty"`
	Tee      any          `json:"tee,omitempty"`
	Auths    any          `json:"auths,omitempty"`
}
