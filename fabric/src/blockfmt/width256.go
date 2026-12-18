//go:build !width384 && !width512

package blockfmt

const HashSize = 32
const CompactLen = 88
const OffTxRoot = 48
const OffTS = 80
