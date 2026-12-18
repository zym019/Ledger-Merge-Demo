package protoutil
import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"github.com/golang/protobuf/proto"
	cb "github.com/hyperledger/fabric-protos-go/common"
	"github.com/pkg/errors"
)
func NewBlock(seqNum uint64, previousHash []byte) *cb.Block {
	block := &cb.Block{}
	block.Header = &cb.BlockHeader{}
	block.Header.Number = seqNum
	block.Header.PreviousHash = previousHash
	block.Header.DataHash = []byte{}
	block.Data = &cb.BlockData{}
	var metadataContents [][]byte
	for i := 0; i < len(cb.BlockMetadataIndex_name); i++ {
		metadataContents = append(metadataContents, []byte{})
	}
	block.Metadata = &cb.BlockMetadata{Metadata: metadataContents}
	return block
}
const (
	headerSlotLen = 32
	headerLen     = 5 * headerSlotLen
	merkleDepth = 16
	chainIDMax = 8
)
func putU64Slot(dst []byte, v uint64) {
	binary.LittleEndian.PutUint64(dst[0:8], v)
}
func copy32Slot(dst []byte, src []byte, what string) {
	if len(src) == 0 {
		return
	}
	if len(src) != headerSlotLen {
		panic(fmt.Sprintf("%s must be %d bytes, got %d (refusing to truncate silently)",
			what, headerSlotLen, len(src)))
	}
	copy(dst, src)
}
func BlockHeaderBytes(b *cb.BlockHeader) []byte {
	cid := []byte(b.ChainId)
	if len(cid) > chainIDMax {
		panic(fmt.Sprintf("chain_id exceeds %d bytes (the circuit only takes word0): %d bytes %q",
			chainIDMax, len(cid), b.ChainId))
	}
	buf := make([]byte, headerLen)
	copy(buf[0:], cid)
	putU64Slot(buf[32:64], b.Number)
	copy32Slot(buf[64:96], b.PreviousHash, "previous_hash")
	copy32Slot(buf[96:128], b.DataHash, "data_hash")
	putU64Slot(buf[128:160], uint64(b.Timestamp))
	return buf
}
func BlockHeaderHash(b *cb.BlockHeader) []byte {
	sum := sha256.Sum256(BlockHeaderBytes(b))
	return sum[:]
}
func merkleNode(l, r [headerSlotLen]byte) [headerSlotLen]byte {
	var buf [2 * headerSlotLen]byte
	copy(buf[:headerSlotLen], l[:])
	copy(buf[headerSlotLen:], r[:])
	return sha256.Sum256(buf[:])
}
func merkleRoot(leaves [][headerSlotLen]byte) []byte {
	if len(leaves) > (1 << merkleDepth) {
		panic(fmt.Sprintf("tx count %d exceeds the tree capacity 2^%d", len(leaves), merkleDepth))
	}
	var zero [merkleDepth + 1][headerSlotLen]byte
	for k := 1; k <= merkleDepth; k++ {
		zero[k] = merkleNode(zero[k-1], zero[k-1])
	}
	at := make(map[int][headerSlotLen]byte, len(leaves))
	for i, l := range leaves {
		at[i] = l
	}
	var build func(level, idx int) [headerSlotLen]byte
	build = func(level, idx int) [headerSlotLen]byte {
		if level == 0 {
			if v, ok := at[idx]; ok {
				return v
			}
			return [headerSlotLen]byte{}
		}
		l := build(level-1, idx<<1)
		r := build(level-1, idx<<1|1)
		if l == zero[level-1] && r == zero[level-1] {
			return zero[level]
		}
		return merkleNode(l, r)
	}
	root := build(merkleDepth, 0)
	return root[:]
}
func BlockDataHash(b *cb.BlockData) []byte {
	leaves := make([][headerSlotLen]byte, len(b.Data))
	for i, d := range b.Data {
		leaves[i] = sha256.Sum256(d)
	}
	return merkleRoot(leaves)
}
func GetChannelIDFromBlockBytes(bytes []byte) (string, error) {
	block, err := UnmarshalBlock(bytes)
	if err != nil {
		return "", err
	}
	return GetChannelIDFromBlock(block)
}
func GetChannelIDFromBlock(block *cb.Block) (string, error) {
	if block == nil || block.Data == nil || block.Data.Data == nil || len(block.Data.Data) == 0 {
		return "", errors.New("failed to retrieve channel id - block is empty")
	}
	var err error
	envelope, err := GetEnvelopeFromBlock(block.Data.Data[0])
	if err != nil {
		return "", err
	}
	payload, err := UnmarshalPayload(envelope.Payload)
	if err != nil {
		return "", err
	}
	if payload.Header == nil {
		return "", errors.New("failed to retrieve channel id - payload header is empty")
	}
	chdr, err := UnmarshalChannelHeader(payload.Header.ChannelHeader)
	if err != nil {
		return "", err
	}
	return chdr.ChannelId, nil
}
func GetMetadataFromBlock(block *cb.Block, index cb.BlockMetadataIndex) (*cb.Metadata, error) {
	if block.Metadata == nil {
		return nil, errors.New("no metadata in block")
	}
	if len(block.Metadata.Metadata) <= int(index) {
		return nil, errors.Errorf("no metadata at index [%s]", index)
	}
	md := &cb.Metadata{}
	err := proto.Unmarshal(block.Metadata.Metadata[index], md)
	if err != nil {
		return nil, errors.Wrapf(err, "error unmarshalling metadata at index [%s]", index)
	}
	return md, nil
}
func GetMetadataFromBlockOrPanic(block *cb.Block, index cb.BlockMetadataIndex) *cb.Metadata {
	md, err := GetMetadataFromBlock(block, index)
	if err != nil {
		panic(err)
	}
	return md
}
func GetConsenterMetadataFromBlock(block *cb.Block) (*cb.Metadata, error) {
	m, err := GetMetadataFromBlock(block, cb.BlockMetadataIndex_SIGNATURES)
	if err != nil {
		return nil, errors.WithMessage(err, "failed to retrieve metadata")
	}
	if len(m.Value) == 0 {
		return GetMetadataFromBlock(block, cb.BlockMetadataIndex_ORDERER)
	}
	obm := &cb.OrdererBlockMetadata{}
	err = proto.Unmarshal(m.Value, obm)
	if err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal orderer block metadata")
	}
	res := &cb.Metadata{}
	err = proto.Unmarshal(obm.ConsenterMetadata, res)
	if err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal consenter metadata")
	}
	return res, nil
}
func GetLastConfigIndexFromBlock(block *cb.Block) (uint64, error) {
	m, err := GetMetadataFromBlock(block, cb.BlockMetadataIndex_SIGNATURES)
	if err != nil {
		return 0, errors.WithMessage(err, "failed to retrieve metadata")
	}
	if len(m.Value) == 0 {
		m, err := GetMetadataFromBlock(block, cb.BlockMetadataIndex_LAST_CONFIG)
		if err != nil {
			return 0, errors.WithMessage(err, "failed to retrieve metadata")
		}
		lc := &cb.LastConfig{}
		err = proto.Unmarshal(m.Value, lc)
		if err != nil {
			return 0, errors.Wrap(err, "error unmarshalling LastConfig")
		}
		return lc.Index, nil
	}
	obm := &cb.OrdererBlockMetadata{}
	err = proto.Unmarshal(m.Value, obm)
	if err != nil {
		return 0, errors.Wrap(err, "failed to unmarshal orderer block metadata")
	}
	return obm.LastConfig.Index, nil
}
func GetLastConfigIndexFromBlockOrPanic(block *cb.Block) uint64 {
	index, err := GetLastConfigIndexFromBlock(block)
	if err != nil {
		panic(err)
	}
	return index
}
func CopyBlockMetadata(src *cb.Block, dst *cb.Block) {
	dst.Metadata = src.Metadata
	InitBlockMetadata(dst)
}
func InitBlockMetadata(block *cb.Block) {
	if block.Metadata == nil {
		block.Metadata = &cb.BlockMetadata{Metadata: [][]byte{{}, {}, {}, {}, {}}}
	} else if len(block.Metadata.Metadata) < int(cb.BlockMetadataIndex_COMMIT_HASH+1) {
		for i := int(len(block.Metadata.Metadata)); i <= int(cb.BlockMetadataIndex_COMMIT_HASH); i++ {
			block.Metadata.Metadata = append(block.Metadata.Metadata, []byte{})
		}
	}
}
func VerifyTransactionsAreWellFormed(block *cb.Block) error {
	if block == nil || block.Data == nil || len(block.Data.Data) == 0 {
		return fmt.Errorf("empty block")
	}
	if IsConfigBlock(block) {
		return nil
	}
	for i, rawTx := range block.Data.Data {
		env := &cb.Envelope{}
		if err := proto.Unmarshal(rawTx, env); err != nil {
			return fmt.Errorf("transaction %d is invalid: %v", i, err)
		}
		if len(env.Payload) == 0 {
			return fmt.Errorf("transaction %d has no payload", i)
		}
		if len(env.Signature) == 0 {
			return fmt.Errorf("transaction %d has no signature", i)
		}
		expected, err := proto.Marshal(env)
		if err != nil {
			return fmt.Errorf("failed re-marshaling envelope: %v", err)
		}
		if len(expected) < len(rawTx) {
			return fmt.Errorf("transaction %d has %d trailing bytes", i, len(rawTx)-len(expected))
		}
		if !bytes.Equal(expected, rawTx) {
			return fmt.Errorf("transaction %d (%s) does not match its raw form (%s)", i,
				base64.StdEncoding.EncodeToString(expected), base64.StdEncoding.EncodeToString(rawTx))
		}
	}
	return nil
}
