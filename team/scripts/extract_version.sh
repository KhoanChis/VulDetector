#!/usr/bin/env bash
# extract_version.sh <ver> [jobs]
#
# A2: extract CFG descriptions and function code for one OpenSSL version.
# Steps (each one is timed and appended to team/results/timing.csv):
#   download    fetch the tag tarball from GitHub and unpack it
#   config      ./config
#   build       scan-build -enable-checker debug.DumpCFG make -j<jobs> 2> cfg_desc.log
#   extract_cfg extract_cfg_desc.py  -> team/data/cfg/<ver>/
#   extract_func extract_func.py     -> team/data/func/<ver>/
#
# Run it inside tmux (the build can take hours), e.g.:
#   tmux new -s cfg_102
#   team/scripts/extract_version.sh 1.0.2 2 2>&1 | tee -a team/results/logs/extract_1.0.2.out
#
# Env:
#   VD_WORK   work dir for sources/logs (default ~/vd_work, outside the repo)
#   FORCE     redo finished steps (their results are overwritten!): FORCE=1 = all steps,
#             or a comma list, e.g. FORCE=build,extract_cfg
#
# Finished steps leave a marker $VD_WORK/<ver>/.done_<step>; a re-run skips them,
# so an interrupted run can be resumed and a finished build is never redone by accident.

set -euo pipefail
# Always '.' as decimal separator (the VM locale is vi_VN, which would write 10,0 into the CSV).
export LC_ALL=C

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 <ver> [jobs]    e.g. $0 1.0.2" >&2
    exit 2
fi

VER="$1"
JOBS="${2:-1}"   # informational only: the build step always uses -j1 (see do_build)
case "$VER" in
    1.0.0|1.0.0c|1.0.1|1.0.1a|1.0.1i|1.0.1s|1.0.2) ;;
    *) echo "warning: '$VER' is not in team/data/versions.txt" >&2 ;;
esac

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TEAM="$REPO/team"
WORK="${VD_WORK:-$HOME/vd_work}/$VER"
TAG="OpenSSL_${VER//./_}"
URL="https://github.com/openssl/openssl/archive/refs/tags/${TAG}.tar.gz"
SRC="$WORK/openssl-$TAG"
CFG_LOG="$WORK/cfg_desc.log"
CFG_OUT="$TEAM/data/cfg/$VER"
COLLISIONS="$TEAM/results/logs/${VER}_cfg_collisions.txt"
FUNC_OUT="$TEAM/data/func/$VER"
TIMING="$TEAM/results/timing.csv"
FORCE="${FORCE:-0}"

command -v scan-build >/dev/null || { echo "scan-build not in PATH" >&2; exit 1; }
command -v clang >/dev/null      || { echo "clang not in PATH" >&2; exit 1; }
command -v python2.7 >/dev/null  || { echo "python2.7 not in PATH" >&2; exit 1; }
[ -n "${TMUX:-}" ] || echo "warning: not inside tmux; a long build dies if this terminal closes" >&2

mkdir -p "$WORK" "$TEAM/results/logs" "$(dirname "$TIMING")"
[ -f "$TIMING" ] || echo "version,step,seconds,note" > "$TIMING"

now() { date +%s.%N; }

# run_step <name> <note> <function>   (skips if marker exists and FORCE!=1)
run_step() {
    local name="$1" note="$2" fn="$3" marker="$WORK/.done_$1" t0 t1 rc=0
    if [ -f "$marker" ] && [ "$FORCE" != 1 ] && [[ ",$FORCE," != *",$name,"* ]]; then
        echo "[$VER] skip $name (done; FORCE=$name to redo)"
        return 0
    fi
    echo "[$VER] === $name: start $(date '+%F %T')"
    t0=$(now)
    "$fn" || rc=$?
    t1=$(now)
    local secs
    secs=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')
    if [ "$rc" -ne 0 ]; then
        echo "[$VER] !!! $name FAILED rc=$rc after ${secs}s" >&2
        echo "$VER,$name,$secs,FAILED rc=$rc $note" >> "$TIMING"
        exit "$rc"
    fi
    echo "$VER,$name,$secs,$note" >> "$TIMING"
    touch "$marker"
    echo "[$VER] === $name: ok in ${secs}s"
}

do_download() {
    rm -rf "$SRC"
    curl -fL --retry 3 -o "$WORK/$TAG.tar.gz" "$URL"
    tar -xzf "$WORK/$TAG.tar.gz" -C "$WORK"
    [ -d "$SRC" ] || { echo "expected dir $SRC not found after untar" >&2; return 1; }
}

do_config() {
    cd "$SRC"
    ./config > "$WORK/config.log" 2>&1
}

do_build() {
    cd "$SRC"
    make clean > /dev/null 2>&1 || true
    # Why -j1: scan-build writes the CFG dumps of every compiler process to the same stderr
    # file; with -j2 two clang processes interleave their lines and extract_cfg_desc.py
    # aborts after ~10% of the CFGs. Do not raise JOBS above 1 for this step.
    # OpenSSL's Makefile hard-codes "CC= gcc", which overrides the CC exported by
    # scan-build. Pass the analyzer wrapper (exported as $CC by scan-build) explicitly.
    scan-build -o "$WORK/scan_reports" -enable-checker debug.DumpCFG \
        sh -c "make -j1 CC=\"\$CC\"" 2> "$CFG_LOG" > "$WORK/make_stdout.log"
    grep -q '(ENTRY)\]' "$CFG_LOG" || {
        echo "no CFG in $CFG_LOG (head below); check that CC was really the analyzer" >&2
        head -n 20 "$CFG_LOG" >&2
        return 1
    }
}

do_extract_cfg() {
    # team copy of extract_cfg_desc.py: counts n_read/n_skip_h/n_overwrite, writes the collision list
    rm -rf "$CFG_OUT"; mkdir -p "$CFG_OUT"
    local rc=0
    ( cd "$REPO/DataPrepare" && python2.7 "$TEAM/scripts/extract_cfg_desc.py" \
        "$CFG_LOG" "$CFG_OUT" "$COLLISIONS" "$SRC" ) > "$WORK/extract_cfg.log" 2>&1 || rc=$?
    grep '^CHECK ' "$WORK/extract_cfg.log" || tail -n 5 "$WORK/extract_cfg.log" >&2
    echo "collisions: $(grep -vc '^#' "$COLLISIONS" 2>/dev/null || echo '?') names -> $COLLISIONS"
    return $rc
}

do_extract_func() {
    rm -rf "$FUNC_OUT"; mkdir -p "$FUNC_OUT"
    # cwd = $WORK so extract_func.py's scratch file test.log never collides between versions
    ( cd "$WORK" && PYTHONPATH="$REPO/DataPrepare" \
        python2.7 "$REPO/DataPrepare/extract_func.py" "$SRC" "$FUNC_OUT" "$SRC" ) \
        > "$WORK/extract_func.log" 2>&1
    echo "func files: $(find "$FUNC_OUT" -type f | wc -l)"
}

echo "[$VER] jobs=$JOBS work=$WORK free RAM: $(free -h | awk '/^Mem:/{print $7}')"

run_step download     "$TAG"            do_download
run_step config       ""                do_config
run_step build        "make -j1"    do_build
run_step extract_cfg  ""                do_extract_cfg
run_step extract_func ""                do_extract_func

echo "[$VER] all steps done. cfg=$CFG_OUT func=$FUNC_OUT timing=$TIMING"
