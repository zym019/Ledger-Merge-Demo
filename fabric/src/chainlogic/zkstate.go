package chainlogic
type ZStateInput struct {
	ChainID string
	XoutRoot Elem
	XinRoot  Elem
	UTXORoot Elem
	Balance uint64
	BalSalt Elem
	TXDepth int
	TreeY    Elem
	HashY    uint64
	HeightY  uint64
	NextIdx uint64
	PrevBlockHash Elem
	PrevHeight    uint64
	PrevTs        uint64
}
func BuildZ0(in *ZStateInput) ([]Elem, error) {
	chain, err := ChainElem(in.ChainID)
	if err != nil {
		return nil, err
	}
	vIn := uint64(3)
	if in.Balance > 0 {
		vIn = 2
	}
	emptyTxRoot := NewSparseTree(nil, in.TXDepth).Root()
	balCommit := HashElems([]Elem{U64Elem(in.Balance), in.BalSalt})
	return []Elem{
		in.XoutRoot,
		in.XinRoot,
		in.UTXORoot,
		balCommit,
		U64Elem(vIn),
		emptyTxRoot,
		in.TreeY,
		U64Elem(in.HashY),
		U64Elem(in.HeightY),
		chain,
		U64Elem(in.NextIdx),
		U64Elem(0),
		U64Elem(0),
		U64Elem(0),
		U64Elem(0),
		in.PrevBlockHash,
		U64Elem(in.PrevHeight),
		U64Elem(in.PrevTs),
		in.XoutRoot,
	}, nil
}
var StateNames = [19]string{
	"xout_root", "xin_root", "utxo_root", "balance", "v",
	"txroot", "tree_y", "hash_y", "height_y", "chain_id", "next_idx",
	"tx_count", "auth_acc", "auth_mint_sum", "auth_burn_sum",
	"block_hash", "prev_height", "prev_ts", "auth_root",
}
