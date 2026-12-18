package pybridge
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"google.golang.org/protobuf/proto"
	"fabric/blockfmt"
	"fabric/gen/chainpb"
	"fabric/headerhash"
)
func AddrToBytes(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("address must not be empty")
	}
	if s[0] >= '0' && s[0] <= '9' {
		b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
		if err != nil {
			return nil, fmt.Errorf("an address starting with a digit must be hex: %q", s)
		}
		if len(b) != 65 || b[0] != 0x04 {
			return nil, fmt.Errorf("starts with a digit => treated as a public key, but length %d / first byte %#x is not a 65B 04 key",
				len(b), b[0])
		}
		return b, nil
	}
	return []byte(s), nil
}
func AddrFromBytes(b []byte) (string, error) {
	if len(b) == 0 {
		return "", nil
	}
	if len(b) == 65 && b[0] == 0x04 {
		return hex.EncodeToString(b), nil
	}
	return string(b), nil
}
type jsonIn struct {
	Ref    string          `json:"ref"`
	Index  uint32          `json:"index"`
	Src    string          `json:"src"`
	Permit json.RawMessage `json:"permit,omitempty"`
}
type jsonOut struct {
	Amount uint64 `json:"amount"`
	Addr   string `json:"addr"`
	Dst    string `json:"dst"`
}
type jsonTx struct {
	ChainID string          `json:"chain_id"`
	Remark  string          `json:"remark"`
	TS      uint64          `json:"ts"`
	TxID    string          `json:"txid"`
	Ins     []jsonIn        `json:"in"`
	Outs    []jsonOut       `json:"out"`
	Auth    json.RawMessage `json:"auth,omitempty"`
}
func TxFromJSON(raw []byte) (*chainpb.Tx, error) {
	var j jsonTx
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("parse tx JSON: %w", err)
	}
	tx := &chainpb.Tx{ChainId: j.ChainID, Ts: j.TS, Remark: j.Remark}
	if j.TxID != "" {
		b, err := hex.DecodeString(j.TxID)
		if err != nil {
			return nil, fmt.Errorf("txid is not hex: %w", err)
		}
		tx.Txid = b
	}
	for _, in := range j.Ins {
		p := &chainpb.TxIn{Index: in.Index, Src: in.Src}
		if in.Ref != "" {
			b, err := hex.DecodeString(in.Ref)
			if err != nil {
				return nil, fmt.Errorf("input ref is not hex: %w", err)
			}
			p.Ref = b
		}
		if len(in.Permit) > 0 && string(in.Permit) != "null" {
			var buf bytes.Buffer
			if err := json.Compact(&buf, in.Permit); err != nil {
				return nil, fmt.Errorf("permit is not valid JSON: %w", err)
			}
			p.Permit = buf.Bytes()
		}
		tx.Ins = append(tx.Ins, p)
	}
	for _, o := range j.Outs {
		ab, err := AddrToBytes(o.Addr)
		if err != nil {
			return nil, err
		}
		tx.Outs = append(tx.Outs, &chainpb.TxOut{Amount: o.Amount, Addr: ab, Dst: o.Dst})
	}
	return tx, nil
}
func TxToJSON(tx *chainpb.Tx) ([]byte, error) {
	ins := make([]map[string]any, 0, len(tx.Ins))
	for _, in := range tx.Ins {
		m := map[string]any{"ref": hex.EncodeToString(in.Ref),
			"index": in.Index, "src": in.Src}
		if len(in.Permit) > 0 {
			m["permit"] = json.RawMessage(in.Permit)
		}
		ins = append(ins, m)
	}
	outs := make([]map[string]any, 0, len(tx.Outs))
	for _, o := range tx.Outs {
		a, err := AddrFromBytes(o.Addr)
		if err != nil {
			return nil, err
		}
		outs = append(outs, map[string]any{"amount": o.Amount, "addr": a, "dst": o.Dst})
	}
	obj := map[string]any{
		"chain_id": tx.ChainId, "remark": tx.Remark, "ts": tx.Ts,
		"txid": hex.EncodeToString(tx.Txid), "in": ins, "out": outs,
	}
	return json.MarshalIndent(obj, "", "  ")
}
func PackBlock(c blockfmt.Compact, txs []*chainpb.Tx) ([]byte, error) {
	h, err := c.Encode()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(h)+4)
	out = append(out, h...)
	n := uint32(len(txs))
	out = append(out, byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
	for i, tx := range txs {
		b, err := marshalTx(tx)
		if err != nil {
			return nil, fmt.Errorf("tx %d encode failed: %w", i, err)
		}
		l := uint32(len(b))
		out = append(out, byte(l), byte(l>>8), byte(l>>16), byte(l>>24))
		out = append(out, b...)
	}
	return out, nil
}
func UnpackBlock(b []byte) (blockfmt.Compact, []*chainpb.Tx, error) {
	var c blockfmt.Compact
	if len(b) < blockfmt.CompactLen+4 {
		return c, nil, fmt.Errorf("block too short: %d bytes", len(b))
	}
	c, err := blockfmt.Decode(b[:blockfmt.CompactLen])
	if err != nil {
		return c, nil, err
	}
	pos := blockfmt.CompactLen
	cnt := uint32(b[pos]) | uint32(b[pos+1])<<8 | uint32(b[pos+2])<<16 | uint32(b[pos+3])<<24
	pos += 4
	txs := make([]*chainpb.Tx, 0, cnt)
	for i := uint32(0); i < cnt; i++ {
		if pos+4 > len(b) {
			return c, nil, fmt.Errorf("tx %d length prefix out of range", i)
		}
		l := uint32(b[pos]) | uint32(b[pos+1])<<8 | uint32(b[pos+2])<<16 | uint32(b[pos+3])<<24
		pos += 4
		if pos+int(l) > len(b) {
			return c, nil, fmt.Errorf("tx %d out of range: need %d, %d left", i, l, len(b)-pos)
		}
		tx := &chainpb.Tx{}
		if err := unmarshalTx(b[pos:pos+int(l)], tx); err != nil {
			return c, nil, fmt.Errorf("tx %d decode failed: %w", i, err)
		}
		txs = append(txs, tx)
		pos += int(l)
	}
	if pos != len(b) {
		return c, nil, fmt.Errorf("%d trailing bytes of extra data", len(b)-pos)
	}
	return c, txs, nil
}
func marshalTx(tx *chainpb.Tx) ([]byte, error) { return proto.Marshal(tx) }
func unmarshalTx(b []byte, tx *chainpb.Tx) error { return proto.Unmarshal(b, tx) }
func TxRootOf(txs []*chainpb.Tx, depth int, v headerhash.Variant) ([headerhash.Size]byte, error) {
	ids := make([][]byte, 0, len(txs))
	for _, tx := range txs {
		if len(tx.Txid) != headerhash.Size {
			return [headerhash.Size]byte{}, fmt.Errorf("txid must be %d bytes, got %d", headerhash.Size, len(tx.Txid))
		}
		ids = append(ids, tx.Txid)
	}
	return headerhash.TxRoot(ids, depth, v)
}
