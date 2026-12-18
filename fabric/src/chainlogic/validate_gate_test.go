package chainlogic
import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)
const gateMaster = "13635322568696015606923071392690532857248884254792084101161027459047989843706"
func gateUTXO(seed byte, addr string, amount uint64) (*UTXO, string) {
	var txid [32]byte
	txid[0] = seed
	u := &UTXO{ChainID: "x1", TxID: txid, Index: 0, Amount: amount,
		Addr: []byte(addr), Dst: "x1", Slot: 0}
	return u, hex.EncodeToString(txid[:])
}
func signForTest(t *testing.T, privScalar []byte, txid [32]byte, remark string) []byte {
	t.Helper()
	priv := secp256k1.PrivKeyFromBytes(privScalar)
	digest := sha256.Sum256(SigMsg(txid, remark))
	sig := ecdsa.Sign(priv, digest[:])
	r, ss := sig.R(), sig.S()
	var out [64]byte
	rb, sb := r.Bytes(), ss.Bytes()
	copy(out[:32], rb[:])
	copy(out[32:], sb[:])
	return out[:]
}
func TestShapeAndDuplicateGates(t *testing.T) {
	alicePriv := DeriveUserPriv(gateMaster, "alice")
	aliceBytes := make([]byte, 32)
	alicePriv.FillBytes(aliceBytes)
	a1, _ := gateUTXO(0xa1, "alice", 100)
	a2, _ := gateUTXO(0xa2, "alice", 40)
	b1, _ := gateUTXO(0xb1, "bob", 50)
	view := func(us ...*UTXO) View {
		v := View{}
		for _, u := range us {
			v[u.Key()] = u
		}
		return v
	}
	newTx := func(ins []TxInFull, outs []TxOut) *Tx {
		return &Tx{ChainID: "x1", TS: 1, TxID: [32]byte{0x77}, Remark: "t",
			Ins: ins, Outs: outs}
	}
	signedA1 := func() TxInFull {
		in := TxInFull{TxIn: TxIn{Ref: a1.TxID, Index: 0, Src: "x1"}}
		in.Permit = []byte(hex.EncodeToString(
			signForTest(t, aliceBytes, [32]byte{0x77}, "t")))
		return in
	}
	bare := func(u *UTXO) TxInFull {
		return TxInFull{TxIn: TxIn{Ref: u.TxID, Index: 0, Src: "x1"}}
	}
	cases := []struct {
		name string
		tx   *Tx
		view View
		want string
	}{
		{
			name: "duplicate input",
			tx: newTx([]TxInFull{bare(a1), bare(a1)},
				[]TxOut{{Amount: 200, Addr: []byte("alice"), Dst: "x1"}}),
			view: view(a1), want: "DUP_INPUT",
		},
		{
			name: "bare inputs across accounts",
			tx: newTx([]TxInFull{bare(a1), bare(b1)},
				[]TxOut{{Amount: 150, Addr: []byte("alice"), Dst: "x1"}}),
			view: view(a1, b1), want: "same account",
		},
		{
			name: "bare input paid to a third party",
			tx: newTx([]TxInFull{bare(a1), bare(a2)},
				[]TxOut{{Amount: 140, Addr: []byte("bob"), Dst: "x1"}}),
			view: view(a1, a2), want: "return in full to the same account",
		},
		{
			name: "mixed bare input spending someone else balance",
			tx: newTx([]TxInFull{signedA1(), bare(b1)},
				[]TxOut{{Amount: 150, Addr: []byte("alice"), Dst: "x1"}}),
			view: view(a1, b1), want: "get back at least",
		},
		{
			name: "cross-chain output with 2 inputs",
			tx: newTx([]TxInFull{signedA1(), bare(b1)},
				[]TxOut{{Amount: 150, Addr: []byte("bob"), Dst: "x2"}}),
			view: view(a1, b1), want: "exactly 1 in-chain input",
		},
		{
			name: "cross-chain output with 2 outputs",
			tx: newTx([]TxInFull{signedA1()},
				[]TxOut{{Amount: 60, Addr: []byte("alice"), Dst: "x2"},
					{Amount: 40, Addr: []byte("alice"), Dst: "x1"}}),
			view: view(a1), want: "exactly 1 output",
		},
		{
			name: "cross-chain input without a single output",
			tx: newTx([]TxInFull{{TxIn: TxIn{Ref: [32]byte{0xcc}, Index: 0, Src: "x2"}}},
				[]TxOut{{Amount: 60, Addr: []byte("alice"), Dst: "x1"},
					{Amount: 40, Addr: []byte("alice"), Dst: "x1"}}),
			view: view(&UTXO{ChainID: "x2", TxID: [32]byte{0xcc}, Index: 0,
				Amount: 100, Addr: []byte("alice"), Dst: "x1"}), want: "land exactly 1 in-chain output",
		},
		{
			name: "cross-chain input without a matching import (minting out of thin air)",
			tx: newTx([]TxInFull{{TxIn: TxIn{Ref: [32]byte{0xdd}, Index: 0, Src: "x2"}}},
				[]TxOut{{Amount: 1000, Addr: []byte("alice"), Dst: "x1"}}),
			view: View{}, want: "imported UTXO referenced by the cross-chain input does not exist",
		},
		{
			name: "cross-chain input amount does not match the import",
			tx: newTx([]TxInFull{{TxIn: TxIn{Ref: [32]byte{0xcc}, Index: 0, Src: "x2"}}},
				[]TxOut{{Amount: 1000, Addr: []byte("alice"), Dst: "x1"}}),
			view: view(&UTXO{ChainID: "x2", TxID: [32]byte{0xcc}, Index: 0,
				Amount: 100, Addr: []byte("alice"), Dst: "x1"}), want: "amount not conserved",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ValidateTx(c.tx, c.view, gateMaster)
			if err == nil {
				t.Fatalf("%s: should have been rejected but passed", c.name)
			}
			if !contains(err.Error(), c.want) {
				t.Fatalf("%s: error message does not contain %q (got %v)", c.name, c.want, err)
			}
		})
	}
}
func TestBareConsolidateAccepted(t *testing.T) {
	a1, _ := gateUTXO(0xa1, "alice", 100)
	a2, _ := gateUTXO(0xa2, "alice", 40)
	v := View{a1.Key(): a1, a2.Key(): a2}
	tx := &Tx{ChainID: "x1", TS: 1, TxID: [32]byte{0x78}, Remark: "consolidate:bob",
		Ins: []TxInFull{
			{TxIn: TxIn{Ref: a1.TxID, Index: 0, Src: "x1"}},
			{TxIn: TxIn{Ref: a2.TxID, Index: 0, Src: "x1"}},
		},
		Outs: []TxOut{{Amount: 140, Addr: []byte("alice"), Dst: "x1"}}}
	if _, err := ValidateTx(tx, v, gateMaster); err != nil {
		t.Fatalf("legal aggregation was rejected: %v", err)
	}
}
