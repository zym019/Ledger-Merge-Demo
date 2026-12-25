package chainlogic
import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)
const ZKVersionTag = "pocdemo/zk_binius/v2-zk"
func (p ZKParams) Sig() string {
	return fmt.Sprintf("k%d_d%d_t%d_y%d_ty%d_n%d",
		p.KDepth, p.Depth, p.TXDepth, p.YDepth, p.TreeY, p.NSrc)
}
func CircuitDigest(circuitID string, nSteps int, p ZKParams) string {
	return hex32(sha256sum([]byte(fmt.Sprintf("%s|cd|%s|%s|%d",
		ZKVersionTag, circuitID, p.Sig(), nSteps))))
}
func VkDigestChip(circuitID string, nSteps int, p ZKParams, mainAnd, chipAnd int) string {
	return hex32(sha256sum([]byte(fmt.Sprintf("%s|vk|chip|%s|%s|%d|main=%d,chip=%d",
		ZKVersionTag, circuitID, p.Sig(), nSteps, mainAnd, chipAnd))))
}
func AndCounts(steps int) (int, int, error) {
	out, err := exec.Command(ZKBinary(), "stats-chip", "--steps", strconv.Itoa(max(1, steps))).Output()
	if err != nil {
		return 0, 0, errf("stats-chip:%w", err)
	}
	var d struct {
		MainAnd int `json:"n_and_main"`
		ChipAnd int `json:"n_and_chip"`
	}
	if err := json.Unmarshal(out, &d); err != nil {
		return 0, 0, errf("stats-chip output parse: %w", err)
	}
	return d.MainAnd, d.ChipAnd, nil
}
var andCountTable = map[string][2]int{
	"k62_d64_t16_y12_ty32_n254": {0, 162493},
}
func AndCountsFor(p ZKParams, steps int) (int, int, error) {
	sig := p.Sig()
	v, ok := andCountTable[sig]
	if !ok {
		return AndCounts(steps)
	}
	if os.Getenv("POC_ZK_CHECK_AND") == "1" {
		ma, ca, err := AndCounts(steps)
		if err != nil {
			return 0, 0, err
		}
		if ma != v[0] || ca != v[1] {
			return 0, 0, errf("and count does not match the constant table (sig=%s): table (%d,%d), measured (%d,%d): "+
				"parameters or hash variant changed, please update andCountTable", sig, v[0], v[1], ma, ca)
		}
		return ma, ca, nil
	}
	return v[0], v[1], nil
}
type ChunkProof struct {
	ProofB64      string   `json:"proof_b64"`
	Z0            []string `json:"z0"`
	ZN            []string `json:"zn"`
	NumSteps      int      `json:"num_steps"`
	NChips        int      `json:"n_chips"`
	CircuitDigest string   `json:"circuit_digest"`
	VkDigest      string   `json:"vk_digest"`
}
type ProofFile struct {
	OK            bool         `json:"ok"`
	Mode          string       `json:"mode"`
	Backend       string       `json:"backend"`
	CircuitID     string       `json:"circuit_id"`
	NChips        int          `json:"n_chips"`
	CircuitDigest string       `json:"circuit_digest"`
	VkDigest      string       `json:"vk_digest"`
	NumSteps      int          `json:"num_steps"`
	ProofB64      string       `json:"proof_b64"`
	Chunks        []ChunkProof `json:"chunks"`
	VKB64         string       `json:"vk_b64"`
	ZN            []string     `json:"zn"`
	Msg           string       `json:"msg"`
}
func SplitPayload(p *ZKPayload, pieces int) ([]*ZKPayload, error) {
	n := len(p.Steps)
	if n == 0 {
		return nil, errf("payload has no steps")
	}
	if len(p.States) != n {
		return nil, errf("splitting needs %d states, got %d (generate them with StateChain first)", n, len(p.States))
	}
	if pieces <= 1 || pieces > n {
		pieces = 1
	}
	bound := func(i int) int {
		return int(float64(i)*float64(n)/float64(pieces) + 0.5)
	}
	var out []*ZKPayload
	for i := 0; i < pieces; i++ {
		a, b := bound(i), bound(i+1)
		if a == b {
			continue
		}
		z0 := p.Z0
		if a > 0 {
			z0 = p.States[a-1]
		}
		zn := p.ZN
		if b < n {
			zn = p.States[b-1]
		}
		out = append(out, &ZKPayload{
			CircuitID: p.CircuitID, NumSteps: b - a, Params: p.Params,
			Z0: z0, ZN: zn, Steps: p.Steps[a:b], Hash: p.Hash,
		})
	}
	return out, nil
}
type PartResult struct {
	Z0    []string
	Proof *ProofFile
}
func MergeProofs(p *ZKPayload, parts []PartResult, mainAnd, chipAnd int) (*ProofFile, error) {
	n := len(p.Steps)
	var chunks []ChunkProof
	var backend string
	var nChips int
	total := 0
	for i, r := range parts {
		if r.Proof == nil || !r.Proof.OK {
			msg := ""
			if r.Proof != nil {
				msg = r.Proof.Msg
			}
			return nil, errf("proof of shard %d is not ok: %s", i, msg)
		}
		backend = pickStr(backend, r.Proof.Backend)
		if nChips == 0 {
			nChips = r.Proof.NChips
		}
		if len(r.Proof.Chunks) > 0 {
			for _, c := range r.Proof.Chunks {
				chunks = append(chunks, c)
				total += c.NumSteps
			}
		} else {
			chunks = append(chunks, ChunkProof{
				ProofB64: r.Proof.ProofB64, Z0: r.Z0, ZN: r.Proof.ZN,
				NumSteps: r.Proof.NumSteps, NChips: r.Proof.NChips,
				CircuitDigest: r.Proof.CircuitDigest, VkDigest: r.Proof.VkDigest,
			})
			total += r.Proof.NumSteps
		}
	}
	if total != n {
		return nil, errf("shard steps total %d != block steps %d", total, n)
	}
	pf := &ProofFile{
		OK: true, Mode: "chip-chunked", Backend: backend, CircuitID: p.CircuitID,
		NChips: nChips, NumSteps: n, ZN: p.ZN,
		CircuitDigest: CircuitDigest(p.CircuitID, n, p.Params),
		VkDigest:      VkDigestChip(p.CircuitID, n, p.Params, mainAnd, chipAnd),
		Chunks:        chunks,
		Msg:           fmt.Sprintf("Go dist_prove: merging %d shards (client side)", len(chunks)),
	}
	if len(chunks) == 1 {
		pf.Mode = "chip"
		pf.ProofB64 = chunks[0].ProofB64
		pf.Chunks = nil
		pf.CircuitDigest = chunks[0].CircuitDigest
		pf.VkDigest = chunks[0].VkDigest
	}
	return pf, nil
}
func pickStr(cur, next string) string {
	if cur != "" {
		return cur
	}
	return next
}
type DistOptions struct {
	Pieces  int
	Chunk   int
	Par     int
	Verify  bool
	WorkDir string
	Hosts []string
	RemoteBin string
	SSHOpts []string
	Transport string
	Keep bool
}
type partJob struct {
	idx int
	in  string
	out string
	z0  []string
}
func DistProve(p *ZKPayload, opt DistOptions) (*ProofFile, error) {
	n := len(p.Steps)
	if opt.Chunk <= 0 {
		opt.Chunk = 64
	}
	if opt.Pieces <= 0 {
		opt.Pieces = (n + opt.Chunk - 1) / opt.Chunk
	}
	parts, err := SplitPayload(p, opt.Pieces)
	if err != nil {
		return nil, err
	}
	dir := opt.WorkDir
	if dir == "" {
		dir, err = os.MkdirTemp("", "distprove-")
		if err != nil {
			return nil, err
		}
		if !opt.Keep {
			defer os.RemoveAll(dir)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	jobs := make([]*partJob, len(parts))
	for i, sub := range parts {
		j := &partJob{idx: i, in: filepath.Join(dir, fmt.Sprintf("part_%02d.json", i)),
			out: filepath.Join(dir, fmt.Sprintf("proof_%02d.json", i)), z0: sub.Z0}
		raw, e := json.Marshal(sub)
		if e != nil {
			return nil, e
		}
		if e = os.WriteFile(j.in, raw, 0o600); e != nil {
			return nil, e
		}
		jobs[i] = j
	}
	if len(opt.Hosts) > 0 {
		err = proveRemote(jobs, opt)
	} else {
		err = proveLocal(jobs, opt)
	}
	if err != nil {
		return nil, err
	}
	results := make([]PartResult, len(jobs))
	for i, j := range jobs {
		b, e := os.ReadFile(j.out)
		if e != nil {
			return nil, errf("shard %d produced no proof: %w", i, e)
		}
		var pf ProofFile
		if e = json.Unmarshal(b, &pf); e != nil {
			return nil, errf("shard %d proof parse: %w", i, e)
		}
		results[i] = PartResult{Z0: j.z0, Proof: &pf}
	}
	ma, ca, err := AndCountsFor(p.Params, n)
	if err != nil {
		return nil, err
	}
	pf, err := MergeProofs(p, results, ma, ca)
	if err != nil {
		return nil, err
	}
	pfPath := filepath.Join(dir, "merged_proof.json")
	if raw, e := json.Marshal(pf); e == nil {
		_ = os.WriteFile(pfPath, raw, 0o600)
	}
	if opt.Verify {
		pp := filepath.Join(dir, "payload.json")
		raw, _ := json.Marshal(p)
		_ = os.WriteFile(pp, raw, 0o600)
		if err := VerifyFile(ZKBinary(), pfPath, pp); err != nil {
			return nil, err
		}
	}
	return pf, nil
}
func proveLocal(jobs []*partJob, opt DistOptions) error {
	exe := ZKBinary()
	if _, err := os.Stat(exe); err != nil {
		return errf("zk_binius unavailable (%s): %w", exe, err)
	}
	par := opt.Par
	if par <= 0 {
		par = len(jobs)
	}
	sem := make(chan struct{}, par)
	errs := make([]error, len(jobs))
	var wg sync.WaitGroup
	for k, j := range jobs {
		wg.Add(1)
		go func(k int, j *partJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cmd := exec.Command(exe, "prove", "--payload", j.in, "--out", j.out,
				"--chip", "--chunk", strconv.Itoa(opt.Chunk))
			if b, err := cmd.CombinedOutput(); err != nil && !exists(j.out) {
				errs[k] = errf("shard %d proof failed: %v (%s)", j.idx, err, tail(string(b), 300))
			}
		}(k, j)
	}
	wg.Wait()
	return firstErr(errs)
}
type RemoteTarget struct {
	Host string
	Bin  string
}
func (t RemoteTarget) String() string { return t.Host + ":" + t.Bin }
func ParseHosts(specs []string, defBin string) []RemoteTarget {
	out := make([]RemoteTarget, 0, len(specs))
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if i := strings.Index(s, ":"); i > 0 && strings.HasPrefix(s[i+1:], "/") {
			out = append(out, RemoteTarget{Host: s[:i], Bin: s[i+1:]})
			continue
		}
		out = append(out, RemoteTarget{Host: s, Bin: defBin})
	}
	return out
}
func proveRemote(jobs []*partJob, opt DistOptions) error {
	defBin := opt.RemoteBin
	if defBin == "" {
		defBin = os.Getenv("POC_ZK_BIN_REMOTE")
	}
	if defBin == "" {
		defBin = ZKBinary()
	}
	targets := ParseHosts(opt.Hosts, defBin)
	if len(targets) < len(jobs) {
		return errf("hosts(%d) fewer than shards(%d): one machine per shard (more machines scale horizontally)",
			len(targets), len(jobs))
	}
	sshBase := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
		"-o", "StrictHostKeyChecking=accept-new"}
	sshBase = append(sshBase, opt.SSHOpts...)
	for _, t := range targets[:len(jobs)] {
		if out, err := runSSH(sshBase, t.Host, "test -x "+t.Bin); err != nil {
			return errf("no executable prover found on %s (%s): %s", t.Host, t.Bin, tail(out, 200))
		}
	}
	tr := strings.ToLower(strings.TrimSpace(opt.Transport))
	usePipe := tr != "scp"
	forcePipe := tr == "pipe"
	errs := make([]error, len(jobs))
	var wg sync.WaitGroup
	for k, j := range jobs {
		wg.Add(1)
		go func(k int, j *partJob, t RemoteTarget) {
			defer wg.Done()
			var pipeErr error
			if usePipe {
				pf, e := proveViaPipe(j, t, opt.Chunk, sshBase)
				if e == nil {
					if raw, me := json.Marshal(pf); me == nil {
						_ = os.WriteFile(j.out, raw, 0o600)
					}
					return
				}
				pipeErr = e
				if forcePipe {
					errs[k] = e
					return
				}
			}
			e := proveViaSCP(j, t, opt.Chunk, sshBase)
			if e == nil {
				return
			}
			if pipeErr != nil {
				errs[k] = errf("%v\n  -> falling back to scp also failed: %v", pipeErr, e)
			} else {
				errs[k] = e
			}
		}(k, j, targets[k])
	}
	wg.Wait()
	return firstErr(errs)
}
const (
	ProofBeginMark = "===BEGIN-ZK-PROOF==="
	ProofEndMark   = "===END-ZK-PROOF==="
)
func extractProof(out []byte) ([]byte, bool) {
	s := string(out)
	i := strings.Index(s, ProofBeginMark)
	if i < 0 {
		return nil, false
	}
	s = s[i+len(ProofBeginMark):]
	j := strings.Index(s, ProofEndMark)
	if j < 0 {
		return nil, false
	}
	return []byte(s[:j]), true
}
func proveViaPipe(j *partJob, t RemoteTarget, chunk int, base []string) (*ProofFile, error) {
	part, err := os.ReadFile(j.in)
	if err != nil {
		return nil, errf("read child payload: %w", err)
	}
	cmdStr := fmt.Sprintf("%s prove --payload - --out - --chip --chunk %d", t.Bin, chunk)
	args := append(append([]string{}, base...), "-T", t.Host, cmdStr)
	c := exec.Command("ssh", args...)
	c.Stdin = bytes.NewReader(part)
	var so, se bytes.Buffer
	c.Stdout, c.Stderr = &so, &se
	runErr := c.Run()
	body, ok := extractProof(so.Bytes())
	if !ok {
		return nil, errf("shard %d: %s did not return the proof with the marker (%v; stdout=%s; stderr=%s)",
			j.idx, t.Host, runErr, tail(so.String(), 160), tail(se.String(), 220))
	}
	var pf ProofFile
	if e := json.Unmarshal(body, &pf); e != nil {
		return nil, errf("shard %d: proof parse failed: %w (stderr=%s)", j.idx, e, tail(se.String(), 200))
	}
	if !pf.OK {
		return nil, errf("shard %d: remote prove returned failure: %s", j.idx, pf.Msg)
	}
	return &pf, nil
}
func proveViaSCP(j *partJob, t RemoteTarget, chunk int, base []string) error {
	rd := fmt.Sprintf("/tmp/distprove_%d_%d", os.Getpid(), j.idx)
	defer func() { _, _ = runSSH(base, t.Host, "rm -rf "+rd) }()
	if out, err := runSSH(base, t.Host, "mkdir -p "+rd); err != nil {
		return errf("shard %d: %s mkdir failed: %s", j.idx, t.Host, tail(out, 200))
	}
	if out, err := runSCP(base, j.in, t.Host+":"+rd+"/part.json"); err != nil {
		return errf("shard %d: upload to %s failed: %s", j.idx, t.Host, tail(out, 200))
	}
	cmd := fmt.Sprintf("cd %s && %s prove --payload part.json --out proof.json --chip --chunk %d",
		rd, t.Bin, chunk)
	out, perr := runSSH(base, t.Host, cmd)
	if sout, serr := runSCP(base, t.Host+":"+rd+"/proof.json", j.out); serr != nil {
		return errf("shard %d: fetch back from %s failed: %s; prove=%v %s",
			j.idx, t.Host, tail(sout, 160), perr, tail(out, 260))
	}
	return nil
}
func runSSH(base []string, host, cmd string) (string, error) {
	args := append(append([]string{}, base...), host, cmd)
	out, err := exec.Command("ssh", args...).CombinedOutput()
	return string(out), err
}
func runSCP(base []string, src, dst string) (string, error) {
	args := append(append([]string{}, base...), "-q", src, dst)
	out, err := exec.Command("scp", args...).CombinedOutput()
	return string(out), err
}
func firstErr(errs []error) error {
	var msgs []string
	for _, e := range errs {
		if e != nil {
			msgs = append(msgs, e.Error())
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return errf("%s", strings.Join(msgs, "\n"))
}
func VerifyFile(exe, proofPath, payloadPath string) error {
	out, err := exec.Command(exe, "verify", "--proof", proofPath, "--payload", payloadPath).
		Output()
	var d struct {
		OK  bool   `json:"ok"`
		Msg string `json:"msg"`
	}
	if json.Unmarshal(out, &d) == nil {
		if d.OK {
			return nil
		}
		return errf("verify failed: %s", d.Msg)
	}
	if err != nil {
		return errf("verify call failed: %w", err)
	}
	return errf("verify output is unparsable: %s", tail(string(out), 200))
}
func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
