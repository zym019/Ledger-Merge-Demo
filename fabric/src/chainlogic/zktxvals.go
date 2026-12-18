package chainlogic
type XoutPre struct {
	TxID Elem
	Dst  string
	Amnt uint64
	Pub  []byte
}
type XinPre struct {
	Ref Elem
	Idx uint64
	Src string
}
type UCreatePre struct {
	TxID Elem
	Idx  uint64
	Amnt uint64
	Pub  []byte
	Dst  string
}
type USpendPre struct {
	TxID Elem
	Idx  uint64
	Amnt uint64
	Src  string
}
type TxValsSpec struct {
	CS                 ZKChainSet
	KDEPTH, DEPTH      int
	TXDEPTH            int
	YDEPTH, TREEYDEPTH int
	XoutTree           *SparseTree
	UTXOTree           *SparseTree
	OutPre             []XoutPre
	InPre              []XinPre
	UCreatePre         []UCreatePre
	USpendPre          []USpendPre
	UCSlots, USSlots   []uint64
	InAmts             []uint64
	AuthEn    int
	AuthAmnt  uint64
	AuthBurn  int
	AuthHash  Elem
	AuthSlot  uint64
	AuthElems [5]Elem
	TxidSelf Elem
	TxChain  Elem
	TxTS     uint64
	InSPV [][]Elem
	TxSibs []Elem
	TxBits []uint64
	Height        uint64
	BlockTS       uint64
	PrevBlockHash Elem
	BalPlain      uint64
	BalSalt       Elem
	AuthSPV *AuthSPVWitness
	CCISPV  *CCISPVStruct
}
type AuthSPVWitness struct {
	HSib       []Elem
	HBit       []uint64
	YC, YH     Elem
	YP, YR     Elem
	YT         Elem
	YBitSib    []Elem
	YBitBit    []uint64
	YBlockHash string
	YBlockHeight uint64
}
type CCISPVStruct struct {
	C, H, P, T, K Elem
	HSib          []Elem
	HBit          []uint64
	TxSib []Elem
	TxBit []uint64
	YC, YH, YP, YR, YT Elem
	YBitSib            []Elem
	YBitBit            []uint64
	SrcElems []Elem
	TreeYRoot Elem
}
func (s *TxValsSpec) TxChainID() string {
	for _, name := range s.CS.Chains {
		e, err := ChainElem(name)
		if err == nil && e == s.TxChain {
			return name
		}
	}
	return ""
}
