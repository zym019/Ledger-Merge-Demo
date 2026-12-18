#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/src"
TARGET="${1:-default}"

case "$TARGET" in
  default|all|256|384|512) ;;
  -h|--help|help)
    echo "usage: bash fabric/build.sh [default|all|256|384|512]"
    exit 0 ;;
  *)
    echo "[fabric] !! unknown target: $TARGET (expected: default | all | 256 | 384 | 512)" >&2
    exit 2 ;;
esac

if [ ! -f "$SRC/go.mod" ]; then
  echo "[fabric] !! cannot find $SRC/go.mod (incomplete source directory)" >&2
  exit 2
fi
if ! command -v go >/dev/null 2>&1; then
  echo "[fabric] ✗ no go found (1.22+ required)" >&2
  exit 2
fi

export GOFLAGS="${GOFLAGS:--mod=mod}"
export GOPROXY="${GOPROXY:-off}"
mkdir -p "$HERE/bin"

echo "[fabric] go    : $(go version)"
echo "[fabric] module: $(sed -n 's/^module //p' "$SRC/go.mod")"

PY_BIN="${PYTHON:-python3}"
IMPL_DIGEST="$("$PY_BIN" "$HERE/tools/impl_digest.py" --root "$(dirname "$HERE")")" || {
  echo "[fabric] ✗ cannot compute the circuit implementation digest" >&2; exit 3; }
echo "[fabric] impl  : $IMPL_DIGEST (injected via -ldflags)"

build_one() {
  local label="$1" tags="$2" out="$3" got
  local ld="-s -w -X fabric/chainlogic.zkImplDigest=$IMPL_DIGEST"
  if [ -n "$tags" ]; then
    ( cd "$SRC" && go build -trimpath -tags "$tags" \
        -ldflags "$ld" \
        -o "$HERE/bin/$out" ./cmd/xchain )
  else
    ( cd "$SRC" && go build -trimpath \
        -ldflags "$ld" \
        -o "$HERE/bin/$out" ./cmd/xchain )
  fi
  chmod +x "$HERE/bin/$out"
  got="$("$HERE/bin/$out" -hashwidth 2>/dev/null | tr -d '[:space:]')" || true
  if [ "$got" != "$label" ]; then
    echo "[fabric] !! bin/$out reports ${got:-no} width, expected $label" >&2
    exit 6
  fi
  echo "[fabric] ok $(ls -lh "$HERE/bin/$out" | awk '{print $5, $9}') ${got}-bit"
}

case "$TARGET" in
  default)
    build_one 256 "" xchain ;;
  256)
    build_one 256 "" xchain.256 ;;
  384)
    build_one 384 width384 xchain.384 ;;
  512)
    build_one 512 width512 xchain.512 ;;
  all)
    build_one 256 "" xchain
    cp -f "$HERE/bin/xchain" "$HERE/bin/xchain.256"
    chmod +x "$HERE/bin/xchain.256"
    echo "[fabric] ok $(ls -lh "$HERE/bin/xchain.256" | awk '{print $5, $9}') 256-bit (copy of xchain)"
    build_one 384 width384 xchain.384
    build_one 512 width512 xchain.512 ;;
esac

echo "[fabric] note: run.sh picks bin/xchain.<width> by the configured hash and verifies -hashwidth"
