#!/usr/bin/env bash
# Issue #169 — AC1 acceptance driver (ONE row in the acceptance table).
#
# Runs every AC1 frozen check through the leg driver and reports what it saw.
# Judged by EXIT CODE + the --expect regex, the way repro-check.sh works:
#
#   at BASE (pre-fix)   the DISCRIMINATING checks FAIL, so this driver exits 1
#                       and its last line names the first one:
#                         "AC1: RED at base - C1 test_complete_inline... failed as expected"
#   at HEAD (fixed)     every check PASSES, the driver exits 0 and prints
#                       "AC1: all N checks passed".
#   any WRONG result     (a PRESERVING check that fails, or a PARTIAL fix)
#                       exits 2 (WRONG-RESULT / PARTIAL-FIX / BROKEN-LEG) so
#                       neither leg can be graded by an unrelated failure.
#
# AMENDED (CHECK_WRONG, plan critic Round 1): the original 9 checks could not
# see (a) a store that refuses ONLY generation 0, (b) a SIGNATURE-ONLY
# conversion of the reconcile core (a None passed at runtime still lands), or
# (c) a refused completion that still publishes a terminal event. Five closing
# checks from tests/unit/test_i169_generation_fencing_gaps.py are added.
#
# AMENDED (CHECK_WRONG, owner ruling 2026-11-27): the v3 set drove NO
# heartbeat and asserted NO absence of the keyword-local fail-open form. The
# owner broadened the AC1 conversion to four more operations.py sites that
# still hand the store a None generation - the inline beat timer, the
# detached beat timer and the two post-body terminals of _execute_body - so
# three DISCRIMINATING checks (C26-C28) and five PRESERVING ones (C29-C33)
# are added from tests/unit/test_i169_heartbeat_fencing.py. C26/C27 pin the
# BEHAVIOUR (a captured-generation-0 beat must NOT refresh a row a
# replacement executor has already fenced), C28 pins the ABSENCE of the
# keyword-local fail-open write form (the guard's own classifier must report
# an empty keyword-local list), and C29-C33 keep the legitimate beats
# landing (the row's own real generation, and the unfenced legacy
# generation-0 row) while the generation write-form guard file keeps passing
# as a whole.
#
# The leg is identified by BEHAVIOUR, never by git identity: before the fix is
# committed the head tree's HEAD equals the base commit, so keying on HEAD
# would mis-grade the fix tree.
#
# Usage: bash tests/unit/_i169_ac1.sh
set -uo pipefail

LEG=tests/unit/_i169_leg.sh
G=tests/unit/test_i169_generation_write_fencing.py
X=tests/unit/test_i169_generation_fencing_gaps.py
H=tests/unit/test_i169_heartbeat_fencing.py

# Each entry: "<evidence-id> <file>::<node>".
DISCRIMINATING=(
  "C1 $G::test_complete_inline_refuses_a_fenced_legacy_row"
  "C2 $G::test_post_body_terminal_refuses_a_row_fenced_mid_body"
  "C3 $G::test_reconcile_core_cannot_write_an_unfenced_generation"
  "C12 $X::test_a_none_generation_fed_to_the_reconcile_core_never_lands_on_a_fenced_row"
  "C13 $X::test_a_refused_inline_completion_publishes_no_terminal_event"
  "C26 $H::test_inline_heartbeat_does_not_refresh_a_fenced_row"
  "C27 $H::test_detached_heartbeat_does_not_refresh_a_fenced_row"
  "C28 $H::test_no_keyword_local_fail_open_generation_write_remains"
)
PRESERVING=(
  "C6 $G::test_own_executor_write_with_its_real_generation_still_matches"
  "C7 $G::test_post_body_terminal_still_completes_the_own_generation_row"
  "C8 $G::test_fail_inline_still_refuses_a_fenced_legacy_row"
  "C9 $G::test_busy_inline_still_refuses_a_fenced_legacy_row"
  "C10 $G::test_execute_body_pre_body_arm_still_refuses_a_fenced_row"
  "C11 $G::test_inline_reconcile_wrapper_still_refuses_a_fenced_legacy_row"
  "C14 $X::test_own_executor_at_generation_zero_still_completes_the_unfenced_legacy_row"
  "C15 $X::test_own_executor_at_generation_zero_still_completes_through_the_post_body_terminal"
  "C16 $X::test_an_accepted_inline_completion_publishes_exactly_one_terminal_event"
  "C29 $H::test_inline_heartbeat_still_refreshes_the_own_generation_row"
  "C30 $H::test_detached_heartbeat_still_refreshes_the_own_generation_row"
  "C31 $H::test_inline_generation_zero_heartbeat_still_refreshes_the_unfenced_legacy_row"
  "C32 $H::test_detached_generation_zero_heartbeat_still_refreshes_the_unfenced_legacy_row"
  "C33 $H::test_the_generation_write_form_guard_file_passes_as_a_whole"
)
TOTAL=$(( ${#DISCRIMINATING[@]} + ${#PRESERVING[@]} ))

disc_failed=()   # DISCRIMINATING checks that FAILED (expected at base only)
wrong=()         # PRESERVING failures
leg_broken=0

run() {  # run <id> <file::node> <kind: disc|pres>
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
    *) # an exit that is not a test verdict (125 = driver refusal, 127/126,
       # a collection error, a timeout): the leg itself is broken.
      printf '%s %s: BROKEN (exit %s)\n' "$id" "${target##*::}" "$rc"
      printf '%s\n' "$out" | tail -8
      leg_broken=1
      return 2 ;;
  esac
}

for entry in "${DISCRIMINATING[@]}"; do
  set -- $entry
  if run "$1" "$2" disc; then :; else
    [ "$?" -eq 1 ] && disc_failed+=("$1 ${2##*::}")
  fi
done
for entry in "${PRESERVING[@]}"; do
  set -- $entry
  run "$1" "$2" pres || wrong+=("$1 ${2##*::} PRESERVING failed")
done

[ "$leg_broken" -eq 0 ] || { echo "AC1: BROKEN-LEG a check did not produce a test verdict"; exit 2; }
if [ "${#wrong[@]}" -ne 0 ]; then
  echo "AC1: WRONG-RESULT ${wrong[*]}"
  exit 2
fi
if [ "${#disc_failed[@]}" -eq 0 ]; then
  echo "AC1: all $TOTAL checks passed"
  exit 0
fi
if [ "${#disc_failed[@]}" -eq "${#DISCRIMINATING[@]}" ]; then
  echo "AC1: RED at base - ${disc_failed[0]} failed as expected"
  exit 1
fi
# Some but not all DISCRIMINATING checks fail: a PARTIAL fix. Never gradeable
# as either base or head.
echo "AC1: PARTIAL-FIX discriminating checks still failing: ${disc_failed[*]}"
exit 2
