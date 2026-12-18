#!/usr/bin/env bash
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO_ROOT="$(cd "$HERE/.." && pwd)"

pkill -f "$HERE/run.py"                                 2>/dev/null
sleep 1
pkill -f "gramine/direct/loader.*$HERE/enclave_tee"     2>/dev/null
pkill -f "gramine/sgx/loader.*$HERE/enclave_tee"        2>/dev/null
sleep 1
pkill -9 -f "gramine/direct/loader.*$HERE/enclave_tee"  2>/dev/null
pkill -9 -f "gramine/sgx/loader.*$HERE/enclave_tee"     2>/dev/null
pkill -9 -f "$HERE/enclave_tee"                         2>/dev/null
echo "tee units stopped (only $DEMO_ROOT; sealed share ciphertext kept in $HERE/data/tee_sealed/)"
