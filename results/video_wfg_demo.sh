#!/usr/bin/env bash
# Run from the repository root, inside Python 2.7 with requirements-py2 and
# clang available. It consumes committed CFG/source files; it does not build OpenSSL.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FUNC=cms_smime.c#do_free_upto
V_CFG="$ROOT/team/data/cfg/1.0.1a/$FUNC"
P_CFG="$ROOT/team/data/cfg/1.0.1s/$FUNC"
V_SRC="$ROOT/team/data/func/1.0.1a/cms_smime.c#small#do_free_upto#133.c"
P_SRC="$ROOT/team/data/func/1.0.1s/cms_smime.c#small#do_free_upto#125.c"
V_OUT=/tmp/vd_demo_wfg/V
P_OUT=/tmp/vd_demo_wfg/P
CWD=/tmp/vd_demo_work

for p in "$V_CFG" "$P_CFG" "$V_SRC" "$P_SRC"; do
    [ -f "$p" ] || { echo "missing committed input: $p" >&2; exit 2; }
done
for p in /tmp/vd_demo_wfg "$CWD"; do
    if [ -e "$p" ]; then
        echo "scratch path already exists; inspect/move it first: $p" >&2
        exit 2
    fi
done
mkdir -p "$V_OUT" "$P_OUT" "$CWD"

export VD_KEYWORDS="$ROOT/team/data/keywords.txt"
export VD_USE_WEIGHT=1 VD_FIX_SLICING=1
# Explicit values bypass any stale /tmp/weight file.
export VD_PRED_DEPTH=5 VD_SUCC_DEPTH=5 VD_PRED_RATIO=0.85 VD_SUCC_RATIO=0.85
export PYTHONPATH="$ROOT/WFGParse:$ROOT/SenLocate:$ROOT"
cd "$CWD" # code2graph.py/cfgcmp.py contain `rm *.plist`; this is isolated scratch.

echo '=== Existing V/P CFGs; CFG build and extract_cfg_desc are skipped ==='
echo "V: $V_CFG"
echo "P: $P_CFG"
clang --version | head -1

echo '=== Generate WFG from V ==='
export VD_WFG_DIR="$V_OUT"
python2.7 "$ROOT/WFGParse/code2graph.py" "$V_CFG" "$V_SRC" -1
echo '=== Generate WFG from P ==='
export VD_WFG_DIR="$P_OUT"
python2.7 "$ROOT/WFGParse/code2graph.py" "$P_CFG" "$P_SRC" -1
echo '=== Compare representative sensitive roots V141 and P131 ==='
python2.7 "$ROOT/SimCompare/cfgcmp.py" \
    "$V_OUT/cms_smime.c#do_free_upto_141" \
    "$P_OUT/cms_smime.c#do_free_upto_131"
echo '=== Output files ==='
find /tmp/vd_demo_wfg -maxdepth 2 -type f -printf '%p\n' | sort
