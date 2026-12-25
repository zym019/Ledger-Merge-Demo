package chainlogic
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)
func TestDigestParity(t *testing.T) {
	cid := DefaultZKParams().CircuitID()
	p := ZKParams{KDepth: 62, Depth: 64, TXDepth: 16, YDepth: 12, TreeY: 32, NSrc: 254}
	if got := p.Sig(); got != "k62_d64_t16_y12_ty32_n254" {
		t.Fatalf("parameter fingerprint mismatch: %q", got)
	}
	cases := []struct {
		n      int
		cd, vk string
	}{
		{1, "ebbd4b692f8e41f6f2d00b324a77e185736ade450e7d900059d5f3987b9ba30c",
			"efd6eed6a1531b3f01c8b2d35d9ccb2f12572b70da5601d3605e3c02f61efd6f"},
		{3, "fefe7d3b7065ea8fc21d2d70e436c4f351621253e1e10eb4a3e57dd60672265c",
			"2cce97c599d4a3b01f62a5d0d07cfd120e330ac3ddd92f0ecc3c23feb0aad34e"},
		{64, "fdd7fa2e254308d13318f4e261b377165d16132189c79b4b05c53950dead116f",
			"a33c471317dcfdfa61b252415b82bf2f7d4288b2dd6bcad27bf7236b3aae1dcd"},
	}
	for _, c := range cases {
		if got := CircuitDigest(cid, c.n, p); got != c.cd {
			t.Errorf("n=%d circuit_digest:go=%s py=%s", c.n, got, c.cd)
		}
		if got := VkDigestChip(cid, c.n, p, 0, 162493); got != c.vk {
			t.Errorf("n=%d vk_digest:go=%s py=%s", c.n, got, c.vk)
		}
	}
}
func dummySpecs(t *testing.T, n int) []*TxValsSpec {
	t.Helper()
	cs := ZKChainSet{Chains: testChains()}
	ce, err := ChainElem("x1")
	if err != nil {
		t.Fatal(err)
	}
	elems, err := TxIDElems("x1", nil, nil, nil, 1795000123)
	if err != nil || len(elems) != 20 {
		t.Fatalf("txid elems:%v(len=%d)", err, len(elems))
	}
	txid := HashElems(elems)
	uniq := NewSparseTree(map[uint64]Elem{}, tdK)
	utxo := NewSparseTree(map[uint64]Elem{}, tdD)
	specs := make([]*TxValsSpec, 0, n)
	for i := 0; i < n; i++ {
		leaves := make(map[uint64]Elem, i)
		for k := 0; k < i; k++ {
			leaves[uint64(k)] = txid
		}
		sibs, bits := NewSparseTree(leaves, tdTX).Path(uint64(i))
		specs = append(specs, &TxValsSpec{
			CS: cs, KDEPTH: tdK, DEPTH: tdD, TXDEPTH: tdTX, YDEPTH: tdY, TREEYDEPTH: tdTY,
			XoutTree: uniq, UTXOTree: utxo,
			TxidSelf: txid, TxChain: ce, TxTS: 1795000123,
			TxSibs: sibs, TxBits: bits,
		})
	}
	return specs
}
func hexState(s []Elem) []string {
	o := make([]string, len(s))
	for i := range o {
		o[i] = hex.EncodeToString(s[i][:])
	}
	return o
}
func TestStateChainParity(t *testing.T) {
	if os.Getenv("POC_ZK_BIN") == "" {
		os.Setenv("POC_ZK_BIN", "/opt/pocdemo3/zkp/bin/zk_binius.blake3")
	}
	if _, err := os.Stat(ZKBinary()); err != nil {
		t.Skipf("missing zk_binius (%s)", ZKBinary())
	}
	const n = 8
	specs := dummySpecs(t, n)
	wr, err := GoWitness(specs)
	if err != nil {
		t.Fatal(err)
	}
	if len(wr.StepRoots) != n {
		t.Fatalf("StepRoots count %d != step count %d", len(wr.StepRoots), n)
	}
	emptyUniq := NewSparseTree(map[uint64]Elem{}, tdK).Root()
	emptyUtxo := NewSparseTree(map[uint64]Elem{}, tdD).Root()
	emptyTx := NewSparseTree(map[uint64]Elem{}, tdTX).Root()
	ce, _ := ChainElem("x1")
	z0 := make([]Elem, 19)
	z0[0], z0[1], z0[18] = emptyUniq, emptyUniq, emptyUniq
	z0[2] = emptyUtxo
	z0[3] = HashElems([]Elem{U64Elem(0), Elem{}})
	z0[4] = U64Elem(3)
	z0[5] = emptyTx
	z0[9] = ce
	states, err := StateChain(z0, wr.Steps, wr.StepRoots)
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != n {
		t.Fatalf("states count %d != %d", len(states), n)
	}
	steps := make([]map[string]string, n)
	for i, v := range wr.Steps {
		m := make(map[string]string, len(WITNames))
		for _, nm := range WITNames {
			e := v[nm]
			m[nm] = hex.EncodeToString(e[:])
		}
		steps[i] = m
	}
	pay := &ZKPayload{CircuitID: "x_step", NumSteps: n,
		Params: ZKParams{KDepth: tdK, Depth: tdD, TXDepth: tdTX, YDepth: tdY,
			TreeY: tdTY, NSrc: len(testChains())},
		Z0: hexState(z0), ZN: hexState(states[n-1]), Steps: steps, Hash: "blake3"}
	b, _ := json.Marshal(pay)
	dir := t.TempDir()
	pf, sf := filepath.Join(dir, "p.json"), filepath.Join(dir, "s.json")
	_ = os.WriteFile(pf, b, 0o600)
	out, _ := exec.Command(ZKBinary(), "replay", "--payload", pf, "--out", sf).CombinedOutput()
	if !exists(sf) {
		t.Fatalf("replay failed: %s", tail(string(out), 400))
	}
	var dump struct {
		States [][]string `json:"states"`
		ZnOK   bool       `json:"zn_ok"`
	}
	rb, _ := os.ReadFile(sf)
	_ = json.Unmarshal(rb, &dump)
	if len(dump.States) != n {
		t.Fatalf("rust states count %d != %d", len(dump.States), n)
	}
	if !dump.ZnOK {
		t.Errorf("zn does not match the final state of the state chain (wrong zn?)")
	}
	bad := 0
	for i := 0; i < n; i++ {
		gs := hexState(states[i])
		for j := 0; j < 19; j++ {
			if !strings.EqualFold(dump.States[i][j], gs[j]) {
				bad++
				if bad <= 8 {
					t.Errorf("step%d z[%d]:go=%s rust=%s", i, j, gs[j][:16], dump.States[i][j][:16])
				}
			}
		}
	}
	if bad == 0 {
		t.Logf("%d steps x 19 elements match Rust eval_states exactly", n)
	}
}
func fixturePayload(n int) *ZKPayload {
	mk := func(seed uint64) Elem { return HashElems([]Elem{U64Elem(seed)}) }
	z0 := make([]Elem, 19)
	for i := range z0 {
		z0[i] = mk(1000 + uint64(i))
	}
	states := make([][]Elem, n)
	for i := 0; i < n; i++ {
		st := make([]Elem, 19)
		for j := range st {
			st[j] = mk(uint64(i*100 + j))
		}
		states[i] = st
	}
	hs := make([][]string, n)
	for i := range states {
		hs[i] = hexState(states[i])
	}
	steps := make([]map[string]string, n)
	for i := range steps {
		steps[i] = map[string]string{"txid_self": fmt.Sprintf("%064x", i)}
	}
	return &ZKPayload{
		CircuitID: "x_step", NumSteps: n,
		Params: ZKParams{KDepth: tdK, Depth: tdD, TXDepth: tdTX, YDepth: tdY,
			TreeY: tdTY, NSrc: len(testChains())},
		Z0: hexState(z0), ZN: hs[n-1], Steps: steps, States: hs, Hash: "blake3",
	}
}
func TestSplitChaining(t *testing.T) {
	const n = 10
	p := fixturePayload(n)
	parts, err := SplitPayload(p, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 4 {
		t.Fatalf("shard count %d != 4", len(parts))
	}
	total := 0
	for i, s := range parts {
		total += len(s.Steps)
		if i == 0 && strings.Join(s.Z0, ",") != strings.Join(p.Z0, ",") {
			t.Errorf("first shard z0 does not inherit the block z0")
		}
		if i == len(parts)-1 && strings.Join(s.ZN, ",") != strings.Join(p.ZN, ",") {
			t.Errorf("last shard zn does not inherit the block zn")
		}
		if i > 0 {
			prevEnd := parts[i-1]
			if strings.Join(s.Z0, ",") != strings.Join(prevEnd.ZN, ",") {
				t.Errorf("z0 of shard %d does not chain to zn of shard %d", i, i-1)
			}
		}
	}
	if total != n {
		t.Errorf("shard steps total %d != %d", total, n)
	}
}
func TestMergeShape(t *testing.T) {
	const n = 10
	p := fixturePayload(n)
	parts, _ := SplitPayload(p, 4)
	var res []PartResult
	seed := uint64(7)
	for i, s := range parts {
		pf := &ProofFile{OK: true, Backend: "binius64", NChips: 1,
			ProofB64: "p" + string(rune('a'+i)), ZN: s.ZN, NumSteps: len(s.Steps),
			CircuitDigest: "cd", VkDigest: "vk"}
		if i == 1 {
			pf.ProofB64 = ""
			half := len(s.Steps) / 2
			pf.Chunks = []ChunkProof{
				{ProofB64: "x", Z0: s.Z0, ZN: s.ZN, NumSteps: half, NChips: 1},
				{ProofB64: "y", Z0: s.Z0, ZN: s.ZN, NumSteps: len(s.Steps) - half, NChips: 1},
			}
		}
		res = append(res, PartResult{Z0: s.Z0, Proof: pf})
		seed++
	}
	m, err := MergeProofs(p, res, 0, 162493)
	if err != nil {
		t.Fatal(err)
	}
	if m.NumSteps != n {
		t.Errorf("merged num_steps=%d != %d", m.NumSteps, n)
	}
	if len(m.Chunks) != 5 {
		t.Errorf("chunks=%d != 5 (flattening failed)", len(m.Chunks))
	}
	if got := CircuitDigest(p.CircuitID, n, p.Params); m.CircuitDigest != got {
		t.Errorf("top-level circuit_digest wrong: %s != %s", m.CircuitDigest, got)
	}
	if got := VkDigestChip(p.CircuitID, n, p.Params, 0, 162493); m.VkDigest != got {
		t.Errorf("top-level vk_digest wrong: %s != %s", m.VkDigest, got)
	}
	sum := 0
	for _, c := range m.Chunks {
		sum += c.NumSteps
	}
	if sum != n {
		t.Errorf("chunk steps total %d != %d", sum, n)
	}
}
func TestExtractProofWithNoise(t *testing.T) {
	noisy := "Welcome to Ubuntu 22.04 LTS\n" +
		"Last login: Fri Dec  4 21:00:00 2026 from 10.1.0.1\n" +
		ProofBeginMark + "\n" +
		"{\n  \"ok\": true,\n  \"num_steps\": 32,\n  \"chunks\": []\n}\n" +
		ProofEndMark + "\n" +
		"[prove] ok num_steps=32 chunks=0 -> stdout (not written to disk)\n"
	body, ok := extractProof([]byte(noisy))
	if !ok {
		t.Fatal("no proof extracted when noise is present")
	}
	var pf ProofFile
	if err := json.Unmarshal(body, &pf); err != nil {
		t.Fatalf("the extracted text is not valid JSON: %v\n%s", err, body)
	}
	if !pf.OK || pf.NumSteps != 32 {
		t.Fatalf("extracted content wrong: ok=%v steps=%d", pf.OK, pf.NumSteps)
	}
	if _, ok := extractProof([]byte(strings.Replace(noisy, ProofEndMark, "", 1))); ok {
		t.Error("missing end marker must not be treated as success")
	}
}
func TestParseHosts(t *testing.T) {
	def := "/opt/pocdemo3/zkp/bin/zk_binius.blake3"
	got := ParseHosts([]string{
		"root@h1", " root@h2:" + def, "h3:/usr/local/bin/zk", "", "h4",
	}, def)
	want := []RemoteTarget{
		{Host: "root@h1", Bin: def}, {Host: "root@h2", Bin: def},
		{Host: "h3", Bin: "/usr/local/bin/zk"}, {Host: "h4", Bin: def},
	}
	if len(got) != len(want) {
		t.Fatalf("host count %d != %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("item %d: %+v != %+v", i, got[i], want[i])
		}
	}
}
