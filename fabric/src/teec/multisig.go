package teec
import (
	"encoding/hex"
	"fmt"
	blst "github.com/supranational/blst/bindings/go"
)
const augDST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_AUG_"
func VerifyAug(pkHex string, msg, sig []byte) bool {
	pkBytes, err := hex.DecodeString(normHex(pkHex))
	if err != nil || len(pkBytes) != 96 || len(sig) != 48 {
		return false
	}
	pk := new(blst.P2Affine).Uncompress(pkBytes)
	if pk == nil || !pk.KeyValidate() {
		return false
	}
	s := new(blst.P1Affine).Uncompress(sig)
	if s == nil {
		return false
	}
	return s.Verify(true, pk, true, msg, []byte(augDST), true, pkBytes)
}
func Aggregate(sigs [][]byte) ([]byte, error) {
	if len(sigs) == 0 {
		return nil, fmt.Errorf("aggregate: empty signature list")
	}
	pts := make([]*blst.P1Affine, 0, len(sigs))
	for i, s := range sigs {
		if len(s) != 48 {
			return nil, fmt.Errorf("signature %d has length %d != 48", i, len(s))
		}
		p := new(blst.P1Affine).Uncompress(s)
		if p == nil {
			return nil, fmt.Errorf("signature %d is not a valid G1 point", i)
		}
		pts = append(pts, p)
	}
	var agg blst.P1Aggregate
	if !agg.Aggregate(pts, true) {
		return nil, fmt.Errorf("signature aggregation failed (contains a non-subgroup point?)")
	}
	out := agg.ToAffine().Compress()
	if len(out) != 48 {
		return nil, fmt.Errorf("aggregated result has an unexpected length: %d", len(out))
	}
	return out, nil
}
func VerifyRegistered(registry map[string]string, signers []string, msg, agg []byte,
	quorum int) bool {
	if len(signers) == 0 || len(signers) < quorum {
		return false
	}
	seen := make(map[string]bool, len(signers))
	pks := make([]*blst.P2Affine, 0, len(signers))
	augs := make([][]byte, 0, len(signers))
	for _, m := range signers {
		if seen[m] {
			return false
		}
		seen[m] = true
		pkHex, ok := registry[m]
		if !ok || pkHex == "" {
			return false
		}
		pkBytes, err := hex.DecodeString(normHex(pkHex))
		if err != nil || len(pkBytes) != 96 {
			return false
		}
		pk := new(blst.P2Affine).Uncompress(pkBytes)
		if pk == nil || !pk.KeyValidate() {
			return false
		}
		pks = append(pks, pk)
		augs = append(augs, pkBytes)
	}
	s := new(blst.P1Affine).Uncompress(agg)
	if s == nil {
		return false
	}
	msgs := make([][]byte, len(pks))
	for i := range msgs {
		msgs[i] = msg
	}
	return s.AggregateVerify(true, pks, true, msgs, []byte(augDST), true, augs)
}
