#!/bin/sh
set -e
cd "$(dirname "$0")"

if ! command -v cargo >/dev/null 2>&1; then
  if [ -x "$HOME/.cargo/bin/cargo" ]; then
    PATH="$HOME/.cargo/bin:$PATH"; export PATH
  fi
fi
command -v cargo >/dev/null 2>&1 || {
  echo "[build] !! cargo not found (install rustup or add ~/.cargo/bin to PATH)" >&2
  exit 2
}

if [ "${ZK_NATIVE:-0}" = "1" ]; then
  : "${RUSTFLAGS:=-C target-cpu=native}"
  echo "[build] WARNING target-cpu=native: the artifact only runs on this machine"
else
  : "${RUSTFLAGS:=-C target-cpu=x86-64-v3}"
fi
export RUSTFLAGS
echo "[build] RUSTFLAGS=$RUSTFLAGS"

build_one() {
  _feat="$1"; _name="$2"; _hv="$3"
  if [ -n "$_feat" ]; then
    cargo build --release --features "$_feat"
  else
    cargo build --release
  fi
  cp -f target/release/zk_binius "bin/$_name"
  chmod +x "bin/$_name"
  ZK_HASH_VARIANT="$_hv" python3 ./pin.py write
  echo "[build] bin/$_name  ($(./bin/$_name stats-chip --steps 1 2>/dev/null | grep -o '"n_and_chip": [0-9]*' | grep -o '[0-9]*') AND/step, hash=$(./bin/$_name hash --digest 2>/dev/null | grep -o '"hash_variant":"[^"]*"' | cut -d: -f2 | tr -d '"'))"
}

if [ "${1:-}" = "all" ]; then
  build_one ""            zk_binius.blake3     blake3
  build_one "hash-sha256" zk_binius.sha256     sha256
  build_one "hash-sha3"   zk_binius.sha3       sha3
  build_one "width-384"   zk_binius.sha3-384   sha3-384
  build_one "width-512"   zk_binius.sha3-512   sha3-512
else
  _hv=$(python3 -c "import json;print((json.load(open('../config.zkp.json')) or {}).get('hash','blake3'))" 2>/dev/null || echo blake3)
  build_one "" "zk_binius.$_hv" "$_hv"
  echo "built: $(pwd)/bin/zk_binius.$_hv"
fi
