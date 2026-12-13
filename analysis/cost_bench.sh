#!/usr/bin/env bash
# Build and run cost_bench.cpp against a built Core tree: cost_bench.sh <core_dir> <vectors.json>
set -e
BIN=${COST_BENCH_BIN:-${TMPDIR:-/tmp}/cost_bench}
C=$1; B=$C/build; H=$(dirname "$0")
g++ -std=c++20 -O2 -DHAVE_CONFIG_H -I$C/src -I$B/src -I$C/src/univalue/include -I$C/src/secp256k1/include \
  "$H/cost_bench.cpp" -o "$BIN" \
  $B/lib/libbitcoin_common.a $B/lib/libbitcoin_consensus.a $B/lib/libbitcoin_util.a $B/lib/libbitcoin_crypto.a $B/lib/libbitcoin_clientversion.a \
  $B/src/univalue/libunivalue.a $B/src/secp256k1/lib/libsecp256k1.a -lpthread
nice -n 5 "$BIN" "$2"
