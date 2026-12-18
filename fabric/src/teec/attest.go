package teec
import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)
type Config struct {
	Members   []string
	Endpoints map[string]string
	T         int
	Pubkeys   map[string]string
	StateDir  string
	SnapEvery int
	ChunkLimit int
	ChunkSize  int
	DeltaBatch int
	Timeout time.Duration
	Logf    func(format string, a ...any)
}
func (c *Config) fill() {
	if c.SnapEvery <= 0 {
		c.SnapEvery = 100
	}
	if c.ChunkLimit <= 0 {
		c.ChunkLimit = 4 * 1024 * 1024
	}
	if c.ChunkSize <= 0 {
		c.ChunkSize = 1024 * 1024
	}
	if c.DeltaBatch <= 0 {
		c.DeltaBatch = 64
	}
	if c.Timeout <= 0 {
		c.Timeout = 300 * time.Second
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}
type Reject struct {
	Msg         string
	Refused     []string
	Reasons     map[string]string
	Unreachable []string
}
func (e *Reject) Error() string { return e.Msg }
type Client struct {
	cfg   Config
	store *Store
	http  *http.Client
	mu    sync.Mutex
	since map[string]int
}
type memberEnt struct {
	sig  []byte
	sc   [3]string
	delt []byte
}
func New(cfg Config) (*Client, error) {
	cfg.fill()
	if len(cfg.Members) == 0 {
		return nil, fmt.Errorf("tee.members is empty")
	}
	if cfg.T < 1 {
		return nil, fmt.Errorf("tee.t invalid: %d", cfg.T)
	}
	for _, m := range cfg.Members {
		if cfg.Endpoints[m] == "" {
			return nil, fmt.Errorf("member %s is missing endpoint", m)
		}
		if cfg.Pubkeys[m] == "" {
			return nil, fmt.Errorf("member %s is not in the public-key registry (run keygen first)", m)
		}
	}
	return &Client{
		cfg:   cfg,
		store: NewStore(cfg.StateDir),
		http:  &http.Client{Timeout: cfg.Timeout},
		since: map[string]int{},
	}, nil
}
func (c *Client) getJSON(url string) (map[string]any, error) {
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("response is not JSON (%d): %s", resp.StatusCode, trunc(string(body), 160))
	}
	return m, nil
}
func (c *Client) postJSON(url string, obj any) (map[string]any, error) {
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("request body serialization failed: %w", err)
	}
	resp, err := c.http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("response is not JSON (HTTP %d): %s", resp.StatusCode,
			trunc(string(body), 160))
	}
	return m, nil
}
func (c *Client) url(member, path string) string {
	return strings.TrimRight(c.cfg.Endpoints[member], "/") + path
}
func (c *Client) MemberVerified(member, chainID string) (map[string]any, error) {
	return c.getJSON(c.url(member, "/verified?chain="+chainID))
}
func (c *Client) YChainHeight(chainID string) (int, bool) {
	best, ok := 0, false
	for _, m := range c.cfg.Members {
		r, err := c.MemberVerified(m, chainID)
		if err != nil {
			continue
		}
		h := asInt(r["y_height"], asInt(r["ychain_height"], -1))
		if !ok || h < best {
			best, ok = h, true
		}
	}
	return best, ok
}
func (c *Client) MemberYChain(member, chainID string) (int, bool) {
	r, err := c.MemberVerified(member, chainID)
	if err != nil {
		return 0, false
	}
	return asInt(r["y_height"], asInt(r["ychain_height"], -1)), true
}
func (c *Client) YChainNew(chainID string, need int,
	fetch func(from, to int) ([]any, error)) ([]any, error) {
	if need < 0 {
		return nil, nil
	}
	cur, ok := c.YChainHeight(chainID)
	if !ok {
		return nil, fmt.Errorf("cannot query the confirmed y-chain height from the TEE (no member reachable)")
	}
	frm := cur + 1
	if need < frm {
		frm = cur
	}
	var out []any
	for need >= frm {
		to := need
		if to > frm+4095 {
			to = frm + 4095
		}
		seg, err := fetch(frm, to)
		if err != nil {
			return nil, fmt.Errorf("fetching the y header span failed (h%d..h%d): %w", frm, to, err)
		}
		out = append(out, seg...)
		frm = to + 1
	}
	return out, nil
}
func (c *Client) EnsureLoaded(chainID string) error {
	for _, m := range c.cfg.Members {
		cur, err := c.MemberVerified(m, chainID)
		if err != nil {
			continue
		}
		if s, _ := cur["x_hash"].(string); s != "" {
			continue
		}
		snap, deltas, err := c.store.Load(m, chainID)
		if err != nil {
			return fmt.Errorf("reading the persisted state of member %s failed: %w", m, err)
		}
		if len(snap) == 0 && len(deltas) == 0 {
			if lg := c.store.LegacyFiles(m); len(lg) > 0 {
				c.cfg.Logf("[teec] WARN member %s has old-layout state files %v"+
					"(this version uses one file per (member, chain) and will not read them automatically) => migrate or remove them first, "+
					"then replay from genesis", m, lg)
			}
			continue
		}
		if err := c.pushState(m, chainID, snap, deltas); err != nil {
			return fmt.Errorf("loading state for member %s failed: %w", m, err)
		}
		c.cfg.Logf("[teec] member %s state loaded (snapshot=%dB deltas=%d)",
			m, len(snap), len(deltas))
	}
	return nil
}
func (c *Client) pushState(member, chain string, snap []byte, deltas [][]byte) error {
	rawSize := len(snap)
	for _, d := range deltas {
		rawSize += len(d)
	}
	enc := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	if rawSize*4/3 <= c.cfg.ChunkLimit {
		body := map[string]any{"chain": chain, "snapshot": nil, "deltas": []string{}}
		if len(snap) > 0 {
			body["snapshot"] = enc(snap)
		}
		ds := make([]string, 0, len(deltas))
		for _, d := range deltas {
			ds = append(ds, enc(d))
		}
		body["deltas"] = ds
		r, err := c.postJSON(c.url(member, "/load_state"), body)
		if err != nil {
			return err
		}
		if ok, _ := r["ok"].(bool); !ok {
			return fmt.Errorf("%v", r["error"])
		}
		if ld, _ := r["loaded"].(map[string]any); ld != nil {
			if s, _ := ld["stopped"].(string); s != "" {
				return fmt.Errorf("WAL is not fully linked: %s", s)
			}
		}
		return nil
	}
	_, _ = c.postJSON(c.url(member, "/load_state"),
		map[string]any{"chain": chain, "snapshot_reset": true})
	off := 0
	for off < len(snap) {
		end := off + c.cfg.ChunkSize
		if end > len(snap) {
			end = len(snap)
		}
		r, err := c.postJSON(c.url(member, "/load_state"), map[string]any{
			"chain": chain, "snapshot_chunk": enc(snap[off:end]),
			"snapshot_offset": off, "snapshot_total": len(snap)})
		if err != nil {
			return err
		}
		if ok, _ := r["ok"].(bool); !ok {
			return fmt.Errorf("%v", r["error"])
		}
		off = end
	}
	for i := 0; i < len(deltas); i += c.cfg.DeltaBatch {
		j := i + c.cfg.DeltaBatch
		if j > len(deltas) {
			j = len(deltas)
		}
		ds := make([]string, 0, j-i)
		for _, d := range deltas[i:j] {
			ds = append(ds, enc(d))
		}
		r, err := c.postJSON(c.url(member, "/load_state"),
			map[string]any{"chain": chain, "deltas": ds})
		if err != nil {
			return err
		}
		if ok, _ := r["ok"].(bool); !ok {
			return fmt.Errorf("%v", r["error"])
		}
		if ld, _ := r["loaded"].(map[string]any); ld != nil {
			if s, _ := ld["stopped"].(string); s != "" {
				return fmt.Errorf("WAL is not fully linked: %s", s)
			}
		}
	}
	return nil
}
func (c *Client) Attest(chainID string, header map[string]any, blockData map[string]any) (map[string]any, error) {
	if blockData == nil {
		return nil, fmt.Errorf("the http backend must provide block_data (the enclave recomputes independently and will not accept headers only)")
	}
	if err := c.EnsureLoaded(chainID); err != nil {
		return nil, err
	}
	height, err := toU64(header["height"])
	if err != nil {
		return nil, fmt.Errorf("header.height:%w", err)
	}
	prev := fmt.Sprint(header["prev"])
	txroot := fmt.Sprint(header["txroot"])
	ts, err := toU64(header["ts"])
	if err != nil {
		return nil, fmt.Errorf("header.ts:%w", err)
	}
	mark := blockData["mark"]
	markInt, err := MarkToFq(mark)
	if err != nil {
		return nil, fmt.Errorf("mark:%w", err)
	}
	msg, err := MarkDigest(chainID, height, prev, txroot, ts, markInt)
	if err != nil {
		return nil, fmt.Errorf("signature preimage: %w", err)
	}
	got := map[string]memberEnt{}
	pagesByMember := map[string]map[string][]byte{}
	var unreachable, refused []string
	reasons := map[string]string{}
	segAll, _ := blockData["y_chain_new"].([]any)
	for _, m := range c.cfg.Members {
		bd := blockData
		if len(segAll) > 0 {
			if cy, ok := c.MemberYChain(m, chainID); ok {
				trim := make([]any, 0, len(segAll))
				for _, it := range segAll {
					if ySegHeight(it) > cy {
						trim = append(trim, it)
					}
				}
				if len(trim) != len(segAll) {
					bd = shallowCopy(blockData)
					bd["y_chain_new"] = trim
				}
			}
		}
		r, err := c.postJSON(c.url(m, "/sign"),
			map[string]any{"block_data": bd, "mark": mark})
		if err != nil {
			unreachable = append(unreachable, m)
			continue
		}
		if ok, _ := r["ok"].(bool); !ok {
			refused = append(refused, m)
			reasons[m] = fmt.Sprint(r["error"])
			continue
		}
		sigHex, _ := r["partial_sig"].(string)
		sig, err := hex.DecodeString(normHex(sigHex))
		if err != nil || len(sig) != 48 {
			refused = append(refused, m)
			reasons[m] = "a member did not return a valid partial_sig"
			continue
		}
		sc := [3]string{fmt.Sprint(r["state_commit"]),
			fmt.Sprint(r["state_commit_prev"]), fmt.Sprint(r["state_digest"])}
		if sc[0] == "" || sc[1] == "" || sc[2] == "" {
			refused = append(refused, m)
			reasons[m] = "a member did not return the state commitment (ledger continuity cannot be checked)"
			continue
		}
		if lst, ok := r["pages_sealed"].([]any); ok && len(lst) > 0 {
			pmPages := pagesByMember[m]
			if pmPages == nil {
				pmPages = map[string][]byte{}
				pagesByMember[m] = pmPages
			}
			for _, it := range lst {
				pm, _ := it.(map[string]any)
				h, _ := pm["h"].(string)
				bl, _ := pm["blob"].(string)
				if h == "" || bl == "" {
					continue
				}
				if raw, derr := base64.StdEncoding.DecodeString(bl); derr == nil {
					pmPages[strings.ToLower(h)] = raw
				}
			}
		}
		var d []byte
		if s, _ := r["state_delta"].(string); s != "" {
			if b, err := base64.StdEncoding.DecodeString(s); err == nil {
				d = b
			}
		}
		got[m] = memberEnt{sig: sig, sc: sc, delt: d}
	}
	for m, e := range got {
		if !VerifyAug(c.cfg.Pubkeys[m], msg, e.sig) {
			refused = append(refused, m)
			reasons[m] = "independent member signature check failed (bad signature / does not match the registry public key)"
			delete(got, m)
			c.cfg.Logf("[teec] h%d dropped a bad signature: %s", height, m)
		}
	}
	scSet := map[string]bool{}
	for _, e := range got {
		scSet[strings.Join(e.sc[:], "|")] = true
	}
	if len(got) > 0 && len(scSet) != 1 {
		var detail []string
		for m, e := range got {
			detail = append(detail, fmt.Sprintf("%s:%s", m, trunc(e.sc[0], 16)))
		}
		sort.Strings(detail)
		return nil, &Reject{Msg: "member state commitments disagree (the ledger forked / member state was swapped, refusing to aggregate): " +
			strings.Join(detail, " "), Refused: refused, Reasons: reasons,
			Unreachable: unreachable}
	}
	if len(refused) > 0 {
		enough := len(got) >= c.cfg.T
		c.cfg.Logf("[teec] h%d has members refusing to sign: %v (%s); reason=%v", height, refused,
			map[bool]string{true: "quorum still met, this block can be produced", false: "not enough signatures, this block will fail"}[enough],
			reasons)
	}
	if len(got) < c.cfg.T {
		return nil, &Reject{
			Msg: fmt.Sprintf("not enough usable signatures: %d < quorum=%d (unreachable=%v, refused=%v, members=%v)",
				len(got), c.cfg.T, unreachable, refused, c.cfg.Members),
			Refused: refused, Reasons: reasons, Unreachable: unreachable}
	}
	names := make([]string, 0, len(got))
	for m := range got {
		names = append(names, m)
	}
	sort.Slice(names, func(i, j int) bool { return memberIdx(names[i]) < memberIdx(names[j]) })
	sigs := make([][]byte, 0, len(names))
	for _, m := range names {
		sigs = append(sigs, got[m].sig)
	}
	agg, err := Aggregate(sigs)
	if err != nil {
		return nil, fmt.Errorf("signature aggregation failed: %w", err)
	}
	if !VerifyRegistered(c.cfg.Pubkeys, names, msg, agg, c.cfg.T) {
		return nil, fmt.Errorf("the aggregated multisig failed registry verification (members/public keys/quorum do not match)")
	}
	if err := c.persist(chainID, got2deltas(got, names)); err != nil {
		return nil, err
	}
	for m, pm := range pagesByMember {
		c.persistPages(m, chainID, pm)
	}
	out := map[string]any{
		"multisig": hex.EncodeToString(agg),
		"signers":  names,
		"mark":     mark,
		"t":        c.cfg.T,
		"n":        len(c.cfg.Members),
	}
	if e, ok := got[names[0]]; ok {
		out["state_commit"] = e.sc[0]
		out["state_commit_prev"] = e.sc[1]
		out["state_digest"] = e.sc[2]
	}
	if len(unreachable) > 0 {
		out["unreachable"] = unreachable
	}
	if len(refused) > 0 {
		out["refused"] = refused
		rr := map[string]string{}
		for k, v := range reasons {
			rr[k] = trunc(v, 400)
		}
		out["refused_reasons"] = rr
	}
	return out, nil
}
func got2deltas(got map[string]memberEnt, names []string) map[string][]byte {
	out := map[string][]byte{}
	for _, m := range names {
		if d := got[m].delt; len(d) > 0 {
			out[m] = d
		}
	}
	return out
}
func (c *Client) SignOne(member, chainID string, blockData map[string]any, mark any) error {
	r, err := c.postJSON(c.url(member, "/sign"),
		map[string]any{"block_data": blockData, "mark": mark})
	if err != nil {
		return err
	}
	if ok, _ := r["ok"].(bool); !ok {
		return fmt.Errorf("%v", r["error"])
	}
	if sd, _ := r["state_delta"].(string); sd != "" {
		if b, derr := base64.StdEncoding.DecodeString(sd); derr == nil {
			c.mu.Lock()
			aerr := c.store.AppendDelta(member, chainID, b)
			c.mu.Unlock()
			if aerr != nil {
				return aerr
			}
		}
	}
	pm := map[string][]byte{}
	if lst, ok := r["pages_sealed"].([]any); ok {
		for _, it := range lst {
			m, _ := it.(map[string]any)
			h, _ := m["h"].(string)
			bl, _ := m["blob"].(string)
			if h == "" || bl == "" {
				continue
			}
			if raw, derr := base64.StdEncoding.DecodeString(bl); derr == nil {
				pm[strings.ToLower(h)] = raw
			}
		}
	}
	c.persistPages(member, chainID, pm)
	return nil
}
func (c *Client) persistPages(member, chainID string, pages map[string][]byte) {
	if len(pages) == 0 {
		return
	}
	root := filepath.Join(filepath.Dir(c.cfg.StateDir), "pages", member, chainID)
	n := 0
	for h, blob := range pages {
		if len(h) < 2 {
			continue
		}
		d := filepath.Join(root, h[:2])
		if err := os.MkdirAll(d, 0o755); err != nil {
			c.cfg.Logf("[teec] WARN page directory creation failed %s: %v", d, err)
			continue
		}
		p := filepath.Join(d, h+".pg")
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, blob, 0o644); err != nil {
			c.cfg.Logf("[teec] WARN page write failed %s: %v", h[:16], err)
			continue
		}
		if err := os.Rename(tmp, p); err != nil {
			c.cfg.Logf("[teec] WARN page rename failed %s: %v", h[:16], err)
			continue
		}
		n++
	}
	if n > 0 {
		c.cfg.Logf("[teec] persisted %d page shards (%s/%s -> %s)", n, member, chainID, root)
	}
}
func (c *Client) persist(chainID string, deltas map[string][]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var failed []string
	for m, blob := range deltas {
		if err := c.store.AppendDelta(m, chainID, blob); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", m, err))
			continue
		}
		c.since[m]++
		if c.since[m] < c.cfg.SnapEvery {
			continue
		}
		if err := c.snapshot(m, chainID); err != nil {
			c.cfg.Logf("[teec] WARN snapshot export for member %s failed: %v (keeping the WAL, retry next round)", m, err)
			continue
		}
		c.since[m] = 0
	}
	if len(failed) > 0 {
		return fmt.Errorf("persisting the state delta failed (signatures are already out, a retry is required): %s",
			strings.Join(failed, "; "))
	}
	return nil
}
func (c *Client) snapshot(member, chainID string) error {
	r, err := c.getJSON(c.url(member, "/state_snapshot?chain="+chainID))
	if err != nil {
		return err
	}
	if ok, _ := r["ok"].(bool); !ok {
		return fmt.Errorf("%v", r["error"])
	}
	s, _ := r["snapshot"].(string)
	if s == "" {
		return fmt.Errorf("a member did not return a snapshot")
	}
	blob, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return fmt.Errorf("snapshot is not valid base64: %w", err)
	}
	return c.store.CommitSnapshot(member, chainID, blob, true)
}
func ySegHeight(it any) int {
	switch v := it.(type) {
	case []any:
		if len(v) > 0 {
			return asInt(v[0], -1)
		}
	case map[string]any:
		if h, ok := v["height"]; ok {
			return asInt(h, -1)
		}
	}
	return -1
}
func asInt(v any, def int) int {
	if v == nil {
		return def
	}
	if n, err := toInt(v); err == nil {
		return n
	}
	return def
}
func memberIdx(m string) int {
	d := ""
	for i := 0; i < len(m); i++ {
		if m[i] >= '0' && m[i] <= '9' {
			d += string(m[i])
		}
	}
	if d == "" {
		return 0
	}
	n := 0
	fmt.Sscanf(d, "%d", &n)
	return n
}
func shallowCopy(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
