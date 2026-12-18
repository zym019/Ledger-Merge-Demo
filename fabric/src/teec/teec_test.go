package teec
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)
type vectors struct {
	SlotHex []struct {
		In  string `json:"in"`
		Out string `json:"out"`
	} `json:"slot_hex"`
	ChainElem []struct {
		In  string `json:"in"`
		Out string `json:"out"`
	} `json:"chain_elem"`
	MarkToFq []struct {
		In  any    `json:"in"`
		Out string `json:"out"`
	} `json:"mark_to_fq"`
	MarkDigest []struct {
		Chain  string `json:"chain"`
		Height uint64 `json:"height"`
		Prev   string `json:"prev"`
		Txroot string `json:"txroot"`
		TS     uint64 `json:"ts"`
		Mark   any    `json:"mark"`
		Out    string `json:"out"`
	} `json:"mark_digest"`
	TxidElems struct {
		Tx  map[string]any `json:"tx"`
		Out []string       `json:"out"`
	} `json:"txid_elems"`
	BLS struct {
		Registry map[string]string `json:"registry"`
		Msg      string            `json:"msg"`
		Sigs     []string          `json:"sigs"`
		Agg3     string            `json:"agg3"`
		Agg4     string            `json:"agg4"`
		Expect   map[string]bool   `json:"expect"`
	} `json:"bls"`
	Depths map[string]int `json:"depths"`
}
func loadVectors(t *testing.T) *vectors {
	t.Helper()
	p := filepath.Join("testdata", "vectors.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("reading %s failed (run the generator first): %v", p, err)
	}
	var v vectors
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("parsing %s failed: %v", p, err)
	}
	return &v
}
func TestSlotHex(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.SlotHex {
		got, err := SlotHex(c.In)
		if err != nil {
			t.Fatalf("SlotHex(%q) returned an error: %v", c.In, err)
		}
		if got.String() != c.Out {
			t.Errorf("SlotHex(%q) = %s, expected %s", trunc(c.In, 20), got, c.Out)
		}
	}
}
func TestChainElem(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.ChainElem {
		got, err := ChainElemInt(c.In)
		if err != nil {
			t.Fatalf("ChainElemInt(%q) returned an error: %v", c.In, err)
		}
		if got.String() != c.Out {
			t.Errorf("ChainElemInt(%q) = %s, expected %s", c.In, got, c.Out)
		}
	}
}
func TestMarkToFq(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.MarkToFq {
		got, err := MarkToFq(c.In)
		if err != nil {
			t.Fatalf("MarkToFq(%v) returned an error: %v", c.In, err)
		}
		if got.String() != c.Out {
			t.Errorf("MarkToFq(%v) = %s, expected %s", c.In, got, c.Out)
		}
	}
}
func TestMarkDigest(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.MarkDigest {
		m, err := MarkToFq(c.Mark)
		if err != nil {
			t.Fatalf("mark %v:%v", c.Mark, err)
		}
		got, err := MarkDigest(c.Chain, c.Height, c.Prev, c.Txroot, c.TS, m)
		if err != nil {
			t.Fatalf("MarkDigest:%v", err)
		}
		if hex.EncodeToString(got) != c.Out {
			t.Errorf("MarkDigest(mark=%v) = %x, expected %s", c.Mark, got, c.Out)
		}
	}
}
func TestTxidElems(t *testing.T) {
	v := loadVectors(t)
	got, err := TxidElems(v.TxidElems.Tx)
	if err != nil {
		t.Fatalf("TxidElems:%v", err)
	}
	if len(got) != len(v.TxidElems.Out) {
		t.Fatalf("element count %d != expected %d", len(got), len(v.TxidElems.Out))
	}
	for i := range got {
		if got[i].String() != v.TxidElems.Out[i] {
			t.Errorf("element %d = %s, expected %s", i, got[i], v.TxidElems.Out[i])
		}
	}
}
func TestBLSVerifyAug(t *testing.T) {
	v := loadVectors(t)
	msg, _ := hex.DecodeString(v.BLS.Msg)
	sig0, _ := hex.DecodeString(v.BLS.Sigs[0])
	pk0 := v.BLS.Registry["t1"]
	if !VerifyAug(pk0, msg, sig0) {
		t.Errorf("single-signature verification failed (wrong aug parameter or DST?)")
	}
	if VerifyAug(pk0, []byte("other"), sig0) {
		t.Errorf("a different message still verifies -- the verification logic has a hole")
	}
}
func TestBLSAggregate(t *testing.T) {
	v := loadVectors(t)
	sigs := make([][]byte, 0, len(v.BLS.Sigs))
	for _, s := range v.BLS.Sigs {
		b, _ := hex.DecodeString(s)
		sigs = append(sigs, b)
	}
	agg3, err := Aggregate(sigs[:3])
	if err != nil {
		t.Fatalf("Aggregate(3):%v", err)
	}
	if hex.EncodeToString(agg3) != v.BLS.Agg3 {
		t.Errorf("3 aggregated results = %x, expected %s (inconsistent aggregation)", agg3, v.BLS.Agg3)
	}
	agg4, err := Aggregate(sigs)
	if err != nil {
		t.Fatalf("Aggregate(4):%v", err)
	}
	if hex.EncodeToString(agg4) != v.BLS.Agg4 {
		t.Errorf("4 aggregated results = %x, expected %s", agg4, v.BLS.Agg4)
	}
}
func TestBLSVerifyRegistered(t *testing.T) {
	v := loadVectors(t)
	msg, _ := hex.DecodeString(v.BLS.Msg)
	agg3, _ := hex.DecodeString(v.BLS.Agg3)
	agg4, _ := hex.DecodeString(v.BLS.Agg4)
	sigs := make([][]byte, 0, 4)
	for _, s := range v.BLS.Sigs {
		b, _ := hex.DecodeString(s)
		sigs = append(sigs, b)
	}
	agg2, _ := Aggregate(sigs[:2])
	cases := map[string]struct {
		signers []string
		msg     []byte
		agg     []byte
		quorum  int
	}{
		"verify3":             {[]string{"t1", "t2", "t3"}, msg, agg3, 3},
		"verify4":             {[]string{"t1", "t2", "t3", "t4"}, msg, agg4, 3},
		"verify2":             {[]string{"t1", "t2"}, msg, agg2, 3},
		"verify_dup":          {[]string{"t1", "t1", "t2"}, msg, agg3, 3},
		"verify_wrongmsg":     {[]string{"t1", "t2", "t3"}, []byte("other"), agg3, 3},
		"verify_unregistered": {[]string{"t1", "t2", "t9"}, msg, agg3, 3},
	}
	for name, c := range cases {
		want, ok := v.BLS.Expect[name]
		if !ok {
			continue
		}
		got := VerifyRegistered(v.BLS.Registry, c.signers, c.msg, c.agg, c.quorum)
		if got != want {
			t.Errorf("%s = %v, expected %v", name, got, want)
		}
	}
	sig0, _ := hex.DecodeString(v.BLS.Sigs[0])
	if VerifyAug(v.BLS.Registry["t2"], msg, sig0) {
		t.Errorf("a t1 signature verified under t2 public key -- member identity is not bound into the signature")
	}
}
func TestConfigDepths(t *testing.T) {
	v := loadVectors(t)
	want := map[string]int{"y": 12, "tree_y": 32, "tx": 16, "utxo": 64, "k": 62}
	for k, w := range want {
		if got, ok := v.Depths[k]; ok && got != w {
			t.Errorf("Python side %s depth = %d, Go assumes %d -- they must be kept in sync", k, got, w)
		}
	}
}
