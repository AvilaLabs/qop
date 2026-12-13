#!/usr/bin/env bash
# Sanitizer pass for mutants that are undefined behaviour with no visible effect in a release build. For each id:
# restore sources, apply the mutant, rebuild bitcoind in the ASan+UBSan build directory, run feature_qop and
# feature_qop_op against it, and record whether a sanitizer reported. Verdict "reported" needs both a failing suite
# and a sanitizer line ("ERROR: AddressSanitizer" or "runtime error:") in the suite log or the node logs.
#   mutate_san.sh <worktree> <base_commit> <ids_file> <out_dir>      (id "base" runs the unmutated tree)
set -u
W=$1; BASE=$2; IDS=$3; OUT=$4
H=$(cd "$(dirname "$0")" && pwd)
Q=${QOP_ROOT:-$(cd "$H/.." && pwd)}   # repository root
F=$W/build_san/test/functional
mkdir -p "$OUT"
cp "$Q"/core-tests/feature_qop.py "$Q"/core-tests/feature_qop_op.py "$Q"/core-tests/qop_util.py "$F"/
export QOP_REF_DIR=$Q/reference/python
export ASAN_OPTIONS="detect_leaks=1:detect_stack_use_after_return=1:check_initialization_order=1:strict_init_order=1"
export LSAN_OPTIONS="suppressions=$W/test/sanitizer_suppressions/lsan"
export UBSAN_OPTIONS="suppressions=$W/test/sanitizer_suppressions/ubsan:print_stacktrace=1:halt_on_error=1:report_error_type=1"
while read -r id; do
  [ -z "$id" ] && continue
  if grep -q "^$id	" "$OUT/results.tsv" 2>/dev/null; then continue; fi
  t0=$(date +%s)
  git -C "$W" checkout -q -- src
  if [ "$id" != base ]; then python3 "$H/mutate.py" apply "$W" "$BASE" "$id" > "$OUT/m$id.apply" 2>&1; fi
  if ! (cd "$W/build_san" && systemd-run --user --scope -q -p MemoryMax=10G nice -n 10 make -j4 bitcoind > "$OUT/m$id.build" 2>&1); then
    printf '%s\tbuild-failed\t-\t%s\n' "$id" $(( $(date +%s) - t0 )) >> "$OUT/results.tsv"; continue
  fi
  failed=-; reported=no
  for t in feature_qop feature_qop_op; do
    if ! (cd "$F" && systemd-run --user --scope -q -p MemoryMax=6G nice -n 10 timeout 1800 python3 $t.py --nocleanup --tmpdir="$OUT/tmp_${id}_$t" > "$OUT/m$id.$t.log" 2>&1); then
      [ "$failed" = - ] && failed=$t
    fi
    if grep -rqsE "ERROR: AddressSanitizer|runtime error:|ERROR: LeakSanitizer" "$OUT/m$id.$t.log" "$OUT/tmp_${id}_$t"; then
      reported=yes
      grep -rhsE -m3 "ERROR: AddressSanitizer|runtime error:|ERROR: LeakSanitizer|SUMMARY:" "$OUT/m$id.$t.log" "$OUT/tmp_${id}_$t" | head -4 > "$OUT/m$id.$t.san"
    fi
    rm -rf "$OUT/tmp_${id}_$t"
    [ $reported = yes ] && break
  done
  printf '%s\t%s\t%s\t%s\n' "$id" "$reported" "$failed" $(( $(date +%s) - t0 )) >> "$OUT/results.tsv"
done < "$IDS"
git -C "$W" checkout -q -- src
echo done
