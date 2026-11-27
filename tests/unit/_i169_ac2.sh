#!/usr/bin/env bash
# Issue #169 — AC2 acceptance driver (ONE row in the acceptance table).
#
# Runs every AC2 frozen check through the leg driver and reports what it saw.
# Judged by EXIT CODE + the --expect regex, the way repro-check.sh works:
#
#   at BASE (pre-fix)   the DISCRIMINATING checks FAIL, so this driver exits 1
#                       and its last line names the first one:
#                         "AC2: RED at base - C4 test_drifted_title... failed as expected"
#   at HEAD (fixed)     every check PASSES, the driver exits 0 and prints
#                       "AC2: all N checks passed".
#   any WRONG result     exits 2 (WRONG-RESULT / PARTIAL-FIX / BROKEN-LEG) so
#                       neither leg can be graded by an unrelated failure.
#
# AMENDED (CHECK_WRONG, plan critic Round 1): the original frozen stub answers
# ANY key by pattern, so it could not see a live probe that never exports the
# observed selector values, and it did not cover the Count-Of helper's
# negative (null/failed frame) counts. Five closing checks from
# tests/unit/test_i169_uia_live_export_shape.py are added; they drive the REAL
# test with PLAIN dict answers shaped like the live probe's JSON.
#
# AMENDED AGAIN (CHECK_WRONG, plan critic Round 2): every check above stubs the
# probe helper, so each one AUTHORS the probe answer and none inspects what the
# real PowerShell emits. A mutant that removes every export from the probe's
# output table (keeping the Python diagnosis) passed all nine. Four STRUCTURAL
# checks from tests/unit/test_i169_uia_probe_export.py are added: they capture
# the REAL `body` the real test hands to the helper and assert on the probe's
# OUTPUT TABLE (its key lines) and on the re-read's POSITION after the four
# requests. No powershell.exe is executed.
#
# The leg is identified by BEHAVIOUR, never by git identity (see _i169_ac1.sh).
#
# Usage: bash tests/unit/_i169_ac2.sh
set -uo pipefail

LEG=tests/unit/_i169_leg.sh
U=tests/unit/test_i169_uia_process_filter_drift.py
V=tests/unit/test_i169_uia_live_export_shape.py
W=tests/unit/test_i169_uia_probe_export.py

# Each entry: "<evidence-id> <file>::<node>".
DISCRIMINATING=(
  "C4 $U::test_drifted_title_reports_a_diagnosis_instead_of_crediting_the_negative"
  "C5 $U::test_drifted_foreground_window_reports_a_diagnosis_instead_of_crediting_the_negative"
  "C17 $V::test_live_shaped_title_drift_names_the_observed_values"
  "C18 $V::test_live_shaped_vanished_window_is_diagnosed_with_its_handle"
  "C19 $V::test_a_negative_right_process_count_is_a_helper_failure_not_drift"
  "C22 $W::test_the_probe_exports_the_selector_values_it_observes"
  "C23 $W::test_the_probe_rereads_the_foreground_after_its_requests"
)
PRESERVING=(
  "C12b $U::test_healthy_probe_answer_still_passes"
  "C13b $U::test_a_real_filter_defect_still_blames_the_process_filter"
  "C20 $V::test_live_shaped_healthy_answer_still_passes"
  "C21 $V::test_live_shaped_genuine_filter_defect_still_blames_the_filter"
  "C24 $W::test_the_probe_output_table_keeps_its_counts"
  "C25 $W::test_the_parser_locates_the_output_table_at_base"
)
TOTAL=$(( ${#DISCRIMINATING[@]} + ${#PRESERVING[@]} ))

disc_failed=()
wrong=()
leg_broken=0

run() {  # run <id> <file::node>
  local id="$1" target="$2" out rc
  out="$(bash "$LEG" "$target" -q -p no:cacheprovider 2>&1)"
  rc=$?
  # Always surface WHICH TREE this sub-check imported (the leg driver's
  # stamp), so the base log proves the base leg graded the base tree. A
  # shell-only filter: the PATH grep is not portable on every host.
  while IFS= read -r line; do
    case "$line" in
      "_i169_leg: "*) printf '%s\n' "$line"; break ;;
    esac
  done <<<"$out"
  case "$rc" in
    0) printf '%s %s: pass\n' "$id" "${target##*::}"; return 0 ;;
    1) printf '%s %s: FAIL\n' "$id" "${target##*::}"; return 1 ;;
    *) printf '%s %s: BROKEN (exit %s)\n' "$id" "${target##*::}" "$rc"
       printf '%s\n' "$out" | tail -8
       leg_broken=1
       return 2 ;;
  esac
}

for entry in "${DISCRIMINATING[@]}"; do
  set -- $entry
  if run "$1" "$2"; then :; else
    [ "$?" -eq 1 ] && disc_failed+=("$1 ${2##*::}")
  fi
done
for entry in "${PRESERVING[@]}"; do
  set -- $entry
  run "$1" "$2" || wrong+=("$1 ${2##*::} PRESERVING failed")
done

[ "$leg_broken" -eq 0 ] || { echo "AC2: BROKEN-LEG a check did not produce a test verdict"; exit 2; }
if [ "${#wrong[@]}" -ne 0 ]; then
  echo "AC2: WRONG-RESULT ${wrong[*]}"
  exit 2
fi
if [ "${#disc_failed[@]}" -eq 0 ]; then
  echo "AC2: all $TOTAL checks passed"
  exit 0
fi
if [ "${#disc_failed[@]}" -eq "${#DISCRIMINATING[@]}" ]; then
  echo "AC2: RED at base - ${disc_failed[0]} failed as expected"
  exit 1
fi
echo "AC2: PARTIAL-FIX discriminating checks still failing: ${disc_failed[*]}"
exit 2
