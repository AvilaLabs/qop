#!/usr/bin/env bash
# H4 driver. For each mutant id in a list: restore sources, apply the mutant, rebuild bitcoind in the mutation
# worktree, run the fast suites in order and stop at the first failure (killed). A mutant that fails to compile
# counts as killed by the compiler. Results go to results.tsv (id, verdict, killer, seconds).
#   mutate_run.sh <worktree> <base_commit> <ids_file> <out_dir>
set -u
W=$1; BASE=$2; IDS=$3; OUT=$4
H=$(cd "$(dirname "$0")" && pwd)
Q=${QOP_ROOT:-$(cd "$H/.." && pwd)}   # repository root
F=$W/build/test/functional
mkdir -p "$OUT"
export QOP_REF_DIR=$Q/reference/python QOP_RUST_BIN=$Q/reference/rust/target/release/qop-verify PREVIOUS_RELEASES_DIR=${PREVIOUS_RELEASES_DIR:-$HOME/previous_releases}
SUITES="feature_qop feature_qop_op feature_qop_tsE feature_qop_ln feature_qop_net"
while read -r id; do
  [ -z "$id" ] && continue
  if grep -q "^$id	" "$OUT/results.tsv" 2>/dev/null; then continue; fi
  t0=$(date +%s)
  git -C "$W" checkout -q -- src
  python3 "$H/mutate.py" apply "$W" "$BASE" "$id" > "$OUT/m$id.apply" 2>&1
  if ! (cd "$W/build" && systemd-run --user --scope -q -p MemoryMax=8G nice -n 10 make -j4 bitcoind > "$OUT/m$id.build" 2>&1); then
    printf '%s\tkilled\tcompiler\t%s\n' "$id" $(( $(date +%s) - t0 )) >> "$OUT/results.tsv"
    continue
  fi
  verdict=survived; killer=-
  for t in $SUITES; do
    if ! (cd "$F" && systemd-run --user --scope -q -p MemoryMax=4G nice -n 10 timeout 600 python3 $t.py --tmpdir="$OUT/tmp_${id}_$t" > "$OUT/m$id.$t.log" 2>&1); then
      verdict=killed; killer=$t; break
    fi
    rm -rf "$OUT/tmp_${id}_$t"
  done
  if [ $verdict = survived ]; then
    for spec in "diff 7 200" "fuzz 11 120"; do
      set -- $spec
      if [ "$1" = diff ]; then
        env QOP_DIFF_SEED=$2 QOP_DIFF_N=$3 bash -c "cd $F && systemd-run --user --scope -q -p MemoryMax=4G nice -n 10 timeout 900 python3 feature_qop_diff.py --tmpdir=$OUT/tmp_${id}_diff" > "$OUT/m$id.diff.log" 2>&1 || { verdict=killed; killer=diff; }
      else
        env QOP_FUZZ_SEED=$2 QOP_FUZZ_N=$3 bash -c "cd $F && systemd-run --user --scope -q -p MemoryMax=4G nice -n 10 timeout 900 python3 feature_qop_fuzz.py --tmpdir=$OUT/tmp_${id}_fuzz" > "$OUT/m$id.fuzz.log" 2>&1 || { verdict=killed; killer=fuzz; }
      fi
      [ $verdict = killed ] && break
    done
  fi
  rm -rf "$OUT"/tmp_${id}_*
  printf '%s\t%s\t%s\t%s\n' "$id" "$verdict" "$killer" $(( $(date +%s) - t0 )) >> "$OUT/results.tsv"
done < "$IDS"
git -C "$W" checkout -q -- src
echo done
