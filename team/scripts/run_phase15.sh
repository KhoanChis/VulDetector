#!/bin/bash
# Phase 15 driver (owner decision 2026-12-15): waits for Phase 13, merges run_vd_new.py, then runs sequentially
#   (1) kw5 + --dedup  -> team/results/scores_kw5_o2.csv   (tag kw5_o2)
#   (2) keywords.txt + --dedup -> team/results/scores.csv   (tag kw27_o2, official)
# Stops at the first failed check (exit != 0); never starts a run if the previous check failed.
set -u
export LC_ALL=C
cd /home/khoan/VulDetector || exit 1
T=team; L=$T/results/logs; LOG=$L/phase15_driver.log
say() { echo "[$(date +%FT%T)] $*" | tee -a "$LOG"; }
die() { say "STOP: $*"; exit 1; }

say "waiting for $L/a4_kw5_full.end (Phase 13)"
until [ -f "$L/a4_kw5_full.end" ]; do sleep 60; done
say "Phase 13 ended: start $(cat $L/a4_kw5_full.start), end $(cat $L/a4_kw5_full.end)"
grep -q '^EXIT=0$' "$L/a4_kw5_full_parent.log" || die "Phase 13 parent log has no EXIT=0"
python3 -I $T/scripts/a4_rows_check.py $T/results/scores_kw5.csv 834 | tee -a "$LOG"; [ "${PIPESTATUS[0]}" = 0 ] || die "scores_kw5.csv failed the 834-row check"
[ "$(sha1sum $T/data/keywords.txt | cut -c1-40)" = 90dee3c7c1547b281cc8511304b9f5e772a1b4f2 ] || die "keywords.txt changed (frozen)"
cmp $T/results/scores.csv $L/first5_kw5_backup/scores.csv || die "scores.csv differs from its backup first5_kw5_backup/scores.csv"

# merge: run_vd_new.py becomes run_vd.py (the pre-merge version is kept)
cp -n $T/scripts/run_vd.py $T/scripts/run_vd_pre_o2.py
cp $T/scripts/run_vd_new.py $T/scripts/run_vd.py && cmp $T/scripts/run_vd_new.py $T/scripts/run_vd.py || die "merge failed"
rm -f $T/scripts/run_vd_new.py
say "merged: run_vd.py now has --dedup/--tag (previous version: scripts/run_vd_pre_o2.py)"

say "RUN 1/2: kw5 + --dedup -> scores_kw5_o2.csv"
date +%FT%T > $L/phase15_run1.start
python2.7 $T/scripts/run_vd.py --tag kw5_o2 --dedup --jobs 3 --out $T/results/scores_kw5_o2.csv > $L/phase15_run1_parent.log 2>&1
rc=$?; date +%FT%T > $L/phase15_run1.end
[ $rc = 0 ] || die "run 1 exit $rc (see $L/phase15_run1_parent.log)"
python3 -I $T/scripts/a4_rows_check.py $T/results/scores_kw5_o2.csv 834 | tee -a "$LOG"; [ "${PIPESTATUS[0]}" = 0 ] || die "scores_kw5_o2.csv failed the 834-row check"

say "RUN 2/2: keywords.txt + --dedup -> scores.csv (official)"
date +%FT%T > $L/phase15_run2.start
python2.7 $T/scripts/run_vd.py --keywords $T/data/keywords.txt --tag kw27_o2 --dedup --jobs 3 --out $T/results/scores.csv > $L/phase15_run2_parent.log 2>&1
rc=$?; date +%FT%T > $L/phase15_run2.end
[ $rc = 0 ] || die "run 2 exit $rc (see $L/phase15_run2_parent.log)"
python3 -I $T/scripts/a4_rows_check.py $T/results/scores.csv 834 | tee -a "$LOG"; [ "${PIPESTATUS[0]}" = 0 ] || die "scores.csv failed the 834-row check"
say "PHASE 15 DONE"
