package chainlogic
import (
	"encoding/hex"
	"fmt"
	"os"
	"testing"
)
func testChains() []string {
	out := make([]string, 0, 254)
	for i := 1; i <= 254; i++ {
		out = append(out, fmt.Sprintf("x%d", i))
	}
	return out
}
const (
	tdK, tdD, tdTX, tdY, tdTY = 62, 64, 16, 12, 32
)
func elemOf(n uint64) Elem { return U64Elem(n) }
func hexElem(s string) Elem {
	var e Elem
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic("bad hex " + s)
	}
	copy(e[:], b)
	return e
}
func mustChain(t *testing.T, s string) Elem {
	t.Helper()
	e, err := ChainElem(s)
	if err != nil {
		t.Fatalf("chain %q: %v", s, err)
	}
	return e
}
func mkSpecs(cs ZKChainSet, uniq, utxo *SparseTree) func() *TxValsSpec {
	return func() *TxValsSpec {
		return &TxValsSpec{
			CS: cs, KDEPTH: tdK, DEPTH: tdD, TXDEPTH: tdTX,
			YDEPTH: tdY, TREEYDEPTH: tdTY,
			XoutTree: uniq, UTXOTree: utxo,
			Height: 7, BlockTS: 1795000123, BalSalt: elemOf(0),
		}
	}
}
func spvAuth(h uint64) *AuthSPVWitness {
	a := &AuthSPVWitness{
		YC: elemOf(0), YH: elemOf(h), YP: HashElems([]Elem{elemOf(1)}),
		YR: HashElems([]Elem{elemOf(2)}), YT: elemOf(1795000000 + h),
	}
	a.HSib = make([]Elem, tdY)
	a.HBit = make([]uint64, tdY)
	for i := range a.HSib {
		a.HSib[i] = HashElems([]Elem{elemOf(100 + uint64(i))})
		a.HBit[i] = uint64(i & 1)
	}
	a.YBitSib = make([]Elem, tdTY)
	a.YBitBit = make([]uint64, tdTY)
	for i := range a.YBitSib {
		a.YBitSib[i] = HashElems([]Elem{elemOf(200 + uint64(i))})
		a.YBitBit[i] = (h >> uint(i)) & 1
	}
	a.YBlockHash = hex.EncodeToString(a.YR[:])
	a.YBlockHeight = h
	return a
}
func spvCCI(tag, yh uint64) *CCISPVStruct {
	c := &CCISPVStruct{
		C:  mustChain2("x1"), H: elemOf(9), P: HashElems([]Elem{elemOf(tag)}),
		T:  HashElems([]Elem{elemOf(tag + 1)}), K: elemOf(2),
		YC: elemOf(0), YH: elemOf(yh), YP: HashElems([]Elem{elemOf(tag + 2)}),
		YR: HashElems([]Elem{elemOf(tag + 3)}), YT: elemOf(1795000000 + yh),
		TreeYRoot: HashElems([]Elem{elemOf(tag + 4)}),
	}
	c.HSib = make([]Elem, tdY)
	c.HBit = make([]uint64, tdY)
	for i := range c.HSib {
		c.HSib[i] = HashElems([]Elem{elemOf(tag*10 + uint64(i))})
		c.HBit[i] = uint64(i & 1)
	}
	c.TxSib = make([]Elem, tdTX)
	c.TxBit = make([]uint64, tdTX)
	for i := range c.TxSib {
		c.TxSib[i] = HashElems([]Elem{elemOf(tag*20 + uint64(i))})
		c.TxBit[i] = 0
	}
	c.YBitSib = make([]Elem, tdTY)
	c.YBitBit = make([]uint64, tdTY)
	for i := range c.YBitSib {
		c.YBitSib[i] = HashElems([]Elem{elemOf(tag*30 + uint64(i))})
		c.YBitBit[i] = (yh >> uint(i)) & 1
	}
	c.SrcElems = make([]Elem, 19)
	for i := range c.SrcElems {
		c.SrcElems[i] = HashElems([]Elem{elemOf(tag*40 + uint64(i))})
	}
	return c
}
func mustChain2(s string) Elem {
	e, err := ChainElem(s)
	if err != nil {
		panic(err)
	}
	return e
}
func compareWitness(t *testing.T, tag string, goRes, exRes *RustWitnessResult) {
	t.Helper()
	if len(goRes.Steps) != len(exRes.Steps) {
		t.Fatalf("[%s] step count mismatch: go=%d exec=%d", tag, len(goRes.Steps), len(exRes.Steps))
	}
	bad := 0
	for i := range goRes.Steps {
		g, e := goRes.Steps[i], exRes.Steps[i]
		for _, nm := range WITNames {
			gv, ev := g[nm], e[nm]
			if gv != ev {
				bad++
				if bad <= 20 {
					t.Errorf("[%s] step%d %-18s go=%s exec=%s", tag, i, nm,
						hex.EncodeToString(gv[:8]), hex.EncodeToString(ev[:8]))
				}
			}
		}
	}
	if goRes.FinalUniqRoot != exRes.FinalUniqRoot {
		bad++
		t.Errorf("[%s] final_uniq_root go=%x exec=%x", tag,
			goRes.FinalUniqRoot[:8], exRes.FinalUniqRoot[:8])
	}
	if goRes.FinalUtxoRoot != exRes.FinalUtxoRoot {
		bad++
		t.Errorf("[%s] final_utxo_root go=%x exec=%x", tag,
			goRes.FinalUtxoRoot[:8], exRes.FinalUtxoRoot[:8])
	}
	if bad == 0 {
		t.Logf("[%s] %d steps x %d fields match exactly", tag, len(goRes.Steps), len(WITNames))
	}
}
func TestWitnessParity(t *testing.T) {
	if os.Getenv("POC_ZK_BIN") == "" {
		os.Setenv("POC_ZK_BIN", "/opt/pocdemo3/zkp/bin/zk_binius.blake3")
	}
	if _, err := os.Stat(ZKBinary()); err != nil {
		t.Skipf("missing zk_binius (%s), skipping the A/B comparison", ZKBinary())
	}
	cs := ZKChainSet{Chains: testChains()}
	txidA := HashElems([]Elem{elemOf(11)})
	txidB := HashElems([]Elem{elemOf(12)})
	mk := func() (*SparseTree, *SparseTree) {
		utxo := NewSparseTree(map[uint64]Elem{0: UTXOKeyOf(txidA, 0, 300)}, tdD)
		uniq := NewSparseTree(map[uint64]Elem{}, tdK)
		return uniq, utxo
	}
	newSpec := func(uniq, utxo *SparseTree) *TxValsSpec {
		return mkSpecs(cs, uniq, utxo)()
	}
	{
		uniq, utxo := mk()
		s := newSpec(uniq, utxo)
		txid := txidB
		s.USpendPre = []USpendPre{{TxID: txidA, Idx: 0, Amnt: 300, Src: "x2"}}
		s.USSlots = []uint64{0}
		s.UCreatePre = []UCreatePre{{TxID: txid, Idx: 0, Amnt: 300, Pub: []byte("alice"), Dst: "x2"}}
		s.UCSlots = []uint64{1}
		s.TxidSelf = txid
		s.TxChain = mustChain2("x2")
		s.TxTS = 1795000123
		s.TxSibs = make([]Elem, tdTX)
		s.TxBits = make([]uint64, tdTX)
		goRes, err := GoWitness([]*TxValsSpec{s})
		if err != nil {
			t.Fatal(err)
		}
		exRes, err := rustWitnessExec([]*TxValsSpec{s})
		if err != nil {
			t.Fatalf("exec: %v", err)
		}
		compareWitness(t, "transfer", goRes, exRes)
	}
	{
		uniq, utxo := mk()
		s := newSpec(uniq, utxo)
		txid := txidB
		ae := [5]Elem{elemOf(1), mustChain2("x2"), elemOf(100), elemOf(1000), HashElems([]Elem{elemOf(77)})}
		s.UCreatePre = []UCreatePre{{TxID: txid, Idx: 0, Amnt: 100, Pub: []byte("alice"), Dst: "x2"}}
		s.UCSlots = []uint64{0}
		s.AuthEn, s.AuthAmnt, s.AuthBurn = 1, 100, 0
		s.AuthElems = ae
		s.AuthHash = HashElems(ae[:])
		s.AuthSlot = cs.AuthSlot(s.AuthHash, tdK)
		s.AuthSPV = spvAuth(5)
		s.TxidSelf = txid
		s.TxChain = mustChain2("x2")
		s.TxTS = 1795000123
		s.TxSibs = make([]Elem, tdTX)
		s.TxBits = make([]uint64, tdTX)
		goRes, err := GoWitness([]*TxValsSpec{s})
		if err != nil {
			t.Fatal(err)
		}
		exRes, err := rustWitnessExec([]*TxValsSpec{s})
		if err != nil {
			t.Fatalf("exec: %v", err)
		}
		compareWitness(t, "mint", goRes, exRes)
	}
	{
		uniq, utxo := mk()
		s := newSpec(uniq, utxo)
		txid := txidB
		s.InPre = []XinPre{{Ref: HashElems([]Elem{elemOf(31)}), Idx: 0, Src: "x1"}}
		s.InAmts = []uint64{100}
		s.CCISPV = spvCCI(31, 5)
		s.UCreatePre = []UCreatePre{{TxID: txid, Idx: 0, Amnt: 100, Pub: []byte("alice"), Dst: "x2"}}
		s.UCSlots = []uint64{0}
		s.TxidSelf = txid
		s.TxChain = mustChain2("x2")
		s.TxTS = 1795000123
		s.TxSibs = make([]Elem, tdTX)
		s.TxBits = make([]uint64, tdTX)
		goRes, err := GoWitness([]*TxValsSpec{s})
		if err != nil {
			t.Fatal(err)
		}
		exRes, err := rustWitnessExec([]*TxValsSpec{s})
		if err != nil {
			t.Fatalf("exec: %v", err)
		}
		compareWitness(t, "cci", goRes, exRes)
	}
	{
		uniq, utxo := mk()
		s0 := newSpec(uniq, utxo)
		ae := [5]Elem{elemOf(1), mustChain2("x2"), elemOf(500), elemOf(1000), HashElems([]Elem{elemOf(88)})}
		s0.UCreatePre = []UCreatePre{{TxID: txidB, Idx: 0, Amnt: 500, Pub: []byte("alice"), Dst: "x2"}}
		s0.UCSlots = []uint64{0}
		s0.AuthEn, s0.AuthAmnt, s0.AuthBurn = 1, 500, 0
		s0.AuthElems = ae
		s0.AuthHash = HashElems(ae[:])
		s0.AuthSlot = cs.AuthSlot(s0.AuthHash, tdK)
		s0.AuthSPV = spvAuth(9)
		s0.TxidSelf = txidB
		s0.TxChain = mustChain2("x2")
		s0.TxTS = 1795000123
		s0.TxSibs = make([]Elem, tdTX)
		s0.TxBits = make([]uint64, tdTX)
		s0.BalPlain = 0
		s1 := newSpec(uniq, utxo)
		s1.USpendPre = []USpendPre{{TxID: txidB, Idx: 0, Amnt: 500, Src: "x2"}}
		s1.USSlots = []uint64{0}
		s1.UCreatePre = []UCreatePre{
			{TxID: txidA, Idx: 0, Amnt: 300, Pub: []byte("bob"), Dst: "x2"},
			{TxID: txidA, Idx: 1, Amnt: 200, Pub: []byte("alice"), Dst: "x2"},
		}
		s1.UCSlots = []uint64{1, 2}
		s1.TxidSelf = txidA
		s1.TxChain = mustChain2("x2")
		s1.TxTS = 1795000124
		s1.TxSibs = make([]Elem, tdTX)
		s1.TxBits = make([]uint64, tdTX)
		s1.BalPlain = 500
		goRes, err := GoWitness([]*TxValsSpec{s0, s1})
		if err != nil {
			t.Fatal(err)
		}
		exRes, err := rustWitnessExec([]*TxValsSpec{s0, s1})
		if err != nil {
			t.Fatalf("exec: %v", err)
		}
		compareWitness(t, "mint+transfer", goRes, exRes)
	}
}
func benchSpecs(n int) []*TxValsSpec {
	cs := ZKChainSet{Chains: testChains()}
	leaves := make(map[uint64]Elem, n)
	for i := 0; i < n; i++ {
		leaves[uint64(i)] = UTXOKeyOf(HashElems([]Elem{elemOf(uint64(i))}), 0, 100)
	}
	utxo := NewSparseTree(leaves, tdD)
	uniq := NewSparseTree(map[uint64]Elem{}, tdK)
	txChain := mustChain2("x2")
	out := make([]*TxValsSpec, 0, n)
	for i := 0; i < n; i++ {
		s := mkSpecs(cs, uniq, utxo)()
		s.USpendPre = []USpendPre{{TxID: HashElems([]Elem{elemOf(uint64(i))}), Idx: 0, Amnt: 100, Src: "x2"}}
		s.USSlots = []uint64{uint64(i)}
		s.UCreatePre = []UCreatePre{
			{TxID: HashElems([]Elem{elemOf(uint64(i) + 1)}), Idx: 0, Amnt: 60, Pub: []byte("alice"), Dst: "x2"},
			{TxID: HashElems([]Elem{elemOf(uint64(i) + 1)}), Idx: 1, Amnt: 40, Pub: []byte("bob"), Dst: "x2"},
		}
		s.UCSlots = []uint64{uint64(n + 2*i), uint64(n + 2*i + 1)}
		s.TxidSelf = HashElems([]Elem{elemOf(uint64(i) + 1)})
		s.TxChain = txChain
		s.TxTS = 1795000123 + uint64(i)
		s.TxSibs = make([]Elem, tdTX)
		s.TxBits = make([]uint64, tdTX)
		out = append(out, s)
	}
	return out
}
func BenchmarkGoWitness200(b *testing.B) {
	specs := benchSpecs(200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := GoWitness(specs); err != nil {
			b.Fatal(err)
		}
	}
}
func BenchmarkExecWitness200(b *testing.B) {
	if os.Getenv("POC_ZK_BIN") == "" {
		os.Setenv("POC_ZK_BIN", "/opt/pocdemo3/zkp/bin/zk_binius.blake3")
	}
	if _, err := os.Stat(ZKBinary()); err != nil {
		b.Skip("missing zk_binius")
	}
	specs := benchSpecs(200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rustWitnessExec(specs); err != nil {
			b.Fatal(err)
		}
	}
}
