#!/usr/bin/env bash
# extract_vp.sh [--validate-v] [CVE ...]
#
# A3: for each CVE of team/data/dataset.csv (or only the CVEs given) build team/data/vuln/<CVE>/
#   V.cfg V.c   copied from team/data/cfg/1.0.1a and team/data/func/1.0.1a (whole-project extraction of A2)
#   P.cfg P.c   the same function at fix_commit, extracted in per-file mode:
#                 git archive <fix_commit> -> ./config -> make links
#                 compile command = `make -n` of the object (so the flags are exactly the Makefile's),
#                 with the compiler replaced by `clang --analyze -Xclang -analyzer-checker=debug.DumpCFG`
#                 -> team copy of extract_cfg_desc.py, and the author's extract_func.py on that single file
#   meta.txt    key=value: file names (they carry the start line that slicing() needs, trap 7) and commits
#
# Why git archive and not `git checkout`: it leaves ~/openssl-git untouched (same tree content).
# Per-file mode was validated on 1.0.1a/cms_smime.c: 22/22 CFGs equal the whole-project CFGs (after
# normalising 0x addresses) and the function file is byte-identical (see setup_log.md).
#
# --validate-v: do not write team/data; re-extract V per-file from the 1.0.1a tag and compare with the A2 files.
# Self-check: exit 1 if any CVE fails or if a CVE dir does not hold exactly V.cfg V.c P.cfg P.c meta.txt.
# Scratch (outside the repo): $VD_WORK/a3/<CVE>/ (logs are kept, the source tree is deleted on success).
set -uo pipefail
export LC_ALL=C

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TEAM="$REPO/team"
GIT="${VD_OPENSSL_GIT:-$HOME/openssl-git}"
WORK="${VD_WORK:-$HOME/vd_work}/a3"
VTAG=1.0.1a
CFG_V="$TEAM/data/cfg/$VTAG"
FUNC_V="$TEAM/data/func/$VTAG"

command -v clang >/dev/null     || { echo "clang not in PATH" >&2; exit 1; }
command -v python2.7 >/dev/null || { echo "python2.7 not in PATH" >&2; exit 1; }
mkdir -p "$WORK"

MODE=extract
if [ "${1:-}" = "--validate-v" ]; then MODE=validate; shift; fi

# cve<TAB>src_file<TAB>function<TAB>fix_commit (python3 csv: the note column can hold commas)
rows="$(python3 - "$TEAM/data/dataset.csv" "$@" <<'EOF'
import csv, sys
want = set(sys.argv[2:])
n = 0
for r in csv.DictReader(open(sys.argv[1], encoding="utf-8")):
    if want and r["cve"] not in want:
        continue
    print("\t".join([r["cve"], r["src_file"], r["function"], r["fix_commit"]]))
    n += 1
if want and n != len(want):
    sys.exit("some CVE not in dataset.csv")
EOF
)" || { echo "cannot read dataset.csv / unknown CVE" >&2; exit 1; }

# find_func_file <dir> <base> <func> : print the single <base>#small#<func>#<line>.c (func compared case-insensitively)
find_func_file() {
    local dir="$1" base="$2" func="$3" f n found=() lf="${3,,}"
    for f in "$dir/$base#small#"*; do
        [ -e "$f" ] || continue
        n="${f##*/}"; n="${n#"$base#small#"}"; n="${n%#*}"
        [ "${n,,}" = "$lf" ] && found+=("$f")
    done
    [ "${#found[@]}" -eq 1 ] || { echo "expected 1 func file for $base#$func in $dir, found ${#found[@]}" >&2; return 1; }
    printf '%s\n' "${found[0]}"
}

# perfile_extract <git-ref> <src_file> <func> <workdir>
# Per-file extraction of <func> at <git-ref>. Leaves <workdir>/cfgout/<base>#<func>, sets PF_FUNC (func file)
# and PF_CMD (the analyzer command).
perfile_extract() {
    local ref="$1" src="$2" func="$3" w="$4"
    local base sub CF cmd arr rc=0 inc
    base="$(basename "$src")"; sub="$(dirname "$src")"
    rm -rf "$w"; mkdir -p "$w/src" "$w/cfgout" "$w/funcout" || return 1
    git -C "$GIT" archive "$ref" | tar -x -C "$w/src" || { echo "git archive $ref failed" >&2; return 1; }
    ( cd "$w/src" && ./config > "$w/config.log" 2>&1 && make links > "$w/links.log" 2>&1 ) \
        || { echo "config / make links failed (see $w/*.log)" >&2; return 1; }
    CF="$(grep '^CFLAG=' "$w/src/Makefile" | head -1 | cut -d= -f2-)"
    [ -n "$CF" ] || { echo "no CFLAG in top Makefile" >&2; return 1; }

    # Reproduce the flags of the real build. crypto/<sub>/ is built by crypto/Makefile, which passes ITS
    # INCLUDES (-I.. -I../.. -I../modes -I../asn1 -I../evp ...) to the sub-make; the sub Makefile's own
    # INCLUDES line is overridden (e.g. crypto/mdc2/Makefile has an empty one). Other dirs (ssl, ...) are
    # built straight from the top Makefile with TOP=.. .
    local margs=(-n -e CC=CCX "CFLAG=$CF")
    case "$sub" in
        crypto/*/*) echo "unsupported depth: $sub" >&2; return 1 ;;
        crypto/*)
            printf 'vd_inc:\n\t@echo $(INCLUDES)\n' > "$w/vd_inc.mk"
            inc="$(cd "$w/src/crypto" && env -i PATH="$PATH" LC_ALL=C make -s -f Makefile -f "$w/vd_inc.mk" ZLIB_INCLUDE= vd_inc)"
            [ -n "$inc" ] || { echo "empty INCLUDES from crypto/Makefile" >&2; return 1; }
            margs+=(TOP=../.. "DIR=${sub#crypto/}" "INCLUDES=$inc") ;;
        *)  margs+=(TOP=.. "DIR=$sub") ;;
    esac
    cmd="$(cd "$w/src/$sub" && env -i PATH="$PATH" LC_ALL=C make "${margs[@]}" "${base%.c}.o" 2>&1 | grep '^CCX ')"
    [ "$(printf '%s\n' "$cmd" | wc -l)" -eq 1 ] || { echo "expected exactly 1 compile command for $src, got: $cmd" >&2; return 1; }
    case "$cmd" in *\"*|*\'*) echo "quote in compile command, cannot split safely: $cmd" >&2; return 1;; esac
    cmd="${cmd/CCX/clang --analyze -Xclang -analyzer-checker=debug.DumpCFG}"
    cmd="${cmd/ -c -o ${base%.c}.o / }"
    case "$cmd" in *" -c -o "*) echo "could not drop '-c -o' from: $cmd" >&2; return 1;; esac
    printf '%s\n' "$cmd" > "$w/analyze_cmd.txt"
    read -r -a arr <<< "$cmd"
    ( cd "$w/src/$sub" && "${arr[@]}" 2> "$w/cfg_desc.log" > /dev/null ) || rc=$?
    [ "$rc" -eq 0 ] || { echo "clang --analyze rc=$rc (see $w/cfg_desc.log)" >&2; return 1; }
    ( cd "$REPO/DataPrepare" && python2.7 "$TEAM/scripts/extract_cfg_desc.py" \
        "$w/cfg_desc.log" "$w/cfgout" "$w/collisions.txt" "$w/src" ) > "$w/extract_cfg.log" 2>&1
    grep -q '^CHECK .*-> PASS' "$w/extract_cfg.log" || { echo "extract_cfg CHECK failed (see $w/extract_cfg.log)" >&2; return 1; }
    ( cd "$w" && python2.7 "$REPO/DataPrepare/extract_func.py" "$w/src/$src" "$w/funcout" "$w/src" ) \
        > "$w/extract_func.log" 2>&1
    [ -f "$w/cfgout/$base#$func" ] || { echo "no CFG $base#$func in $w/cfgout" >&2; return 1; }
    PF_FUNC="$(find_func_file "$w/funcout" "$base" "$func")" || return 1
    PF_CMD="$cmd"
}

do_one() {
    local cve="$1" src="$2" func="$3" fix="$4"
    local base out w vfunc
    base="$(basename "$src")"
    out="$TEAM/data/vuln/$cve"
    w="$WORK/$cve"
    mkdir -p "$out" || return 1

    # ---- V (A2 whole-project extraction of 1.0.1a)
    [ -f "$CFG_V/$base#$func" ] || { echo "no V CFG $CFG_V/$base#$func" >&2; return 1; }
    vfunc="$(find_func_file "$FUNC_V" "$base" "$func")" || return 1

    # ---- P (per-file extraction at fix_commit)
    perfile_extract "$fix" "$src" "$func" "$w" || return 1

    # ---- publish into team/data/vuln/<CVE>/
    cp "$CFG_V/$base#$func" "$out/V.cfg" && cp "$vfunc" "$out/V.c" \
        && cp "$w/cfgout/$base#$func" "$out/P.cfg" && cp "$PF_FUNC" "$out/P.c" || return 1
    {
        echo "cve=$cve"
        echo "src_file=$src"
        echo "function=$func"
        echo "fix_commit=$fix"
        echo "v_tag=OpenSSL_${VTAG//./_}"
        echo "v_func_file=${vfunc##*/}"
        echo "p_func_file=${PF_FUNC##*/}"
        echo "p_cfg_name=$base#$func"
        echo "p_compile_cmd=$PF_CMD"
    } > "$out/meta.txt"
    rm -rf "$w/src"
}

# validate_v: re-extract V in per-file mode (tag 1.0.1a) and compare with the A2 whole-project output:
# CFG equal after normalising 0x addresses, function file byte-identical.
validate_v() {
    local cve="$1" src="$2" func="$3" base w vfunc
    base="$(basename "$src")"; w="$WORK/validate_V/$cve"
    perfile_extract "OpenSSL_${VTAG//./_}" "$src" "$func" "$w" || return 1
    vfunc="$(find_func_file "$FUNC_V" "$base" "$func")" || return 1
    cmp -s "$PF_FUNC" "$vfunc" || { echo "func file differs from whole-project: $PF_FUNC vs $vfunc" >&2; return 1; }
    diff -q <(sed -E 's/0x[0-9a-f]+/0xADDR/g' "$w/cfgout/$base#$func") \
            <(sed -E 's/0x[0-9a-f]+/0xADDR/g' "$CFG_V/$base#$func") > /dev/null \
        || { echo "CFG differs from whole-project (after 0x normalisation)" >&2; return 1; }
    rm -rf "$w/src"
}

n_in=0; n_ok=0; failed=()
while IFS=$'\t' read -r cve src func fix; do
    [ -n "$cve" ] || continue
    n_in=$((n_in + 1))
    t0=$(date +%s)
    if [ "$MODE" = validate ]; then fn=validate_v; else fn=do_one; fi
    if "$fn" "$cve" "$src" "$func" "$fix"; then
        n_ok=$((n_ok + 1)); echo "OK   $cve  $func  ($(( $(date +%s) - t0 )) s)"
    else
        failed+=("$cve"); echo "FAIL $cve  $func" >&2
    fi
done <<< "$rows"

if [ "$MODE" = validate ]; then
    echo "CHECK validate-V input=$n_in identical=$n_ok failed=${#failed[@]} ${failed[*]:-}"
    [ "$n_in" -gt 0 ] && [ "$n_ok" -eq "$n_in" ] || exit 1
    exit 0
fi

# self-check: every CVE has exactly the 5 expected files
n_dir=0
while IFS=$'\t' read -r cve _; do
    [ -n "$cve" ] || continue
    d="$TEAM/data/vuln/$cve"
    got="$(ls "$d" 2>/dev/null | sort | tr '\n' ' ')"
    [ "$got" = "P.c P.cfg V.c V.cfg meta.txt " ] && n_dir=$((n_dir + 1)) || echo "CHECK: $cve has: $got" >&2
done <<< "$rows"
echo "CHECK input=$n_in ok=$n_ok dirs_complete=$n_dir failed=${#failed[@]} ${failed[*]:-}"
[ "$n_in" -gt 0 ] && [ "$n_ok" -eq "$n_in" ] && [ "$n_dir" -eq "$n_in" ] || exit 1
