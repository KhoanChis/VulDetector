#!/usr/bin/env bash
# run_all_versions.sh <ver>...
# A2: run extract_version.sh for each version, one after another (make -j1 inside).
# A version that fails is recorded and the next one still runs. Prints a summary table at the end.
# Run inside tmux:  tmux new -s cfg_all 'team/scripts/run_all_versions.sh 1.0.1a 1.0.0 ...'
# Exit code is 1 if any version failed.

set -uo pipefail
export LC_ALL=C

[ $# -ge 1 ] || { echo "usage: $0 <ver>..." >&2; exit 2; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TEAM="$REPO/team"
WORK_ROOT="${VD_WORK:-$HOME/vd_work}"
LOGS="$TEAM/results/logs"
SUMMARY="$LOGS/a2_summary.txt"
mkdir -p "$LOGS"

declare -A RC SECS
for v in "$@"; do
    echo "################ $v: start $(date '+%F %T') ################"
    t0=$(date +%s)
    "$TEAM/scripts/extract_version.sh" "$v" 1 2>&1 | tee -a "$LOGS/extract_$v.out"
    RC[$v]=${PIPESTATUS[0]}
    SECS[$v]=$(( $(date +%s) - t0 ))
    if [ "${RC[$v]}" -ne 0 ]; then
        echo "################ $v: FAILED rc=${RC[$v]} after ${SECS[$v]}s; continuing with the next version ################"
    else
        echo "################ $v: done in ${SECS[$v]}s ################"
    fi
done

# ---- summary table (counts are re-measured from disk, not trusted from the step output) ----
{
    printf '%-8s %-5s %6s %9s %10s %11s %9s\n' version check ENTRY cfg_files func_files collisions time_s
    nfail=0
    for v in "$@"; do
        log="$WORK_ROOT/$v/cfg_desc.log"
        chk=$(grep '^CHECK ' "$WORK_ROOT/$v/extract_cfg.log" 2>/dev/null | tail -n 1)
        entry=$([ -f "$log" ] && grep -c '(ENTRY)\]' "$log" || echo NA)
        ncfg=$([ -d "$TEAM/data/cfg/$v" ] && find "$TEAM/data/cfg/$v" -type f | wc -l || echo NA)
        nfunc=$([ -d "$TEAM/data/func/$v" ] && find "$TEAM/data/func/$v" -type f | wc -l || echo NA)
        coll=$(sed -n 's/^# .* \([0-9][0-9]*\) names.*/\1/p' "$LOGS/${v}_cfg_collisions.txt" 2>/dev/null | head -n 1)
        status=FAIL
        # PASS needs: all steps rc=0 AND the CHECK line of the extractor says PASS AND func files exist
        if [ "${RC[$v]}" -eq 0 ] && [[ "$chk" == *"-> PASS" ]] && [ "$nfunc" != NA ] && [ "$nfunc" -gt 0 ]; then
            status=PASS
        else
            nfail=$((nfail + 1))
        fi
        printf '%-8s %-5s %6s %9s %10s %11s %9s\n' "$v" "$status" "$entry" "$ncfg" "$nfunc" "${coll:-NA}" "${SECS[$v]}"
    done
    echo
    echo "failed versions: $nfail"
} | tee "$SUMMARY"

# exit non-zero if any version failed
grep -q '^failed versions: 0$' "$SUMMARY"
