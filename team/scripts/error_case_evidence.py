#!/usr/bin/python3
"""B6 step 2: print the evidence of one (CVE, version) pair for ASW_fix and ASW_fix_diff (official run, tag kw27_o2).
Read-only. Shows: patch lines, root lines, best-matching WFG pair (T,V) and (T,P), tie count, top-weight nodes.
usage: python3 -I team/scripts/error_case_evidence.py CVE VERSION [--nodes N]
"""
import argparse, ast, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import matrix_lib as L

KINDS = ["VarDecl", "FunctionDecl", "FieldDecl", "DeclRefExpr", "IntegerLiteral", "TypeDefDecl", "EnumConstantDecl",
         "BinaryOperator", "ParenExpr", "CStyleCastExpr", "CallExpr", "UnaryOperator", "CompoundStmt", "IfStmt",
         "StringLiteral", "ArraySubscriptExpr", "PureAttr", "ConstAttr", "DeclStmt", "ReturnStmt", "InitListExpr",
         "goto", "AsmLabelAttr", "ConditionalOperator", "EnumDecl", "case", "AsmStmt", "NullStmt", "StmtExpr",
         "ContinueStmt", "ImplicitCastExpr", "for", "do", "while", "switch", "case", "if", "else", "continue",
         "return", "goto", "break"]  # WFGParse/ast_feature.py selected_kinds (second assignment is the one in use)
MATRIX = os.path.join(L.RESULTS, 'matrix', 'kw27_o2')


def staged_source_ci(wfg_path):
    """matrix_lib.staged_source is case-sensitive; extract_func lower-cases function file names (trap 14)."""
    import glob
    d = os.path.dirname(wfg_path)
    key_dir = os.path.relpath(d, os.path.dirname(os.path.dirname(d)))
    src_dir = os.path.join(os.path.dirname(os.path.dirname(d)), 'src', key_dir)
    base = os.path.basename(wfg_path).rsplit('_', 1)[0]
    if base in ('V.cfg', 'P.cfg'):
        cands = glob.glob(os.path.join(src_dir, '*.c'))
    else:
        want = base.replace('#', '#small#', 1).lower() + '#'
        cands = [f for f in glob.glob(os.path.join(glob.escape(src_dir), '*.c'))
                 if os.path.basename(f).lower().startswith(want)]
    if len(cands) != 1:
        raise RuntimeError('cannot find staged source for %s: %r' % (wfg_path, cands))
    return cands[0]


L.staged_source = staged_source_ci


def load(config, cve, ver):
    with open(os.path.join(MATRIX, config, '%s__%s.json' % (cve, ver))) as fd:
        return json.load(fd)


def wfg(path):
    with open(path) as fd:
        return ast.literal_eval(fd.readline())


def src_lines(path):
    src = L.staged_source(path)
    with open(src, errors='replace') as fd:
        return fd.read().split('\n'), L.start_line(os.path.basename(src))


def text(path, absline):
    lines, s = src_lines(path)
    i = absline - s
    return lines[i].strip() if 0 <= i < len(lines) else '?'


def vec(v):
    return ' '.join('%s:%d' % (KINDS[i], n) for i, n in enumerate(v) if n)


def best(M):
    b = (-1.0, 0, 0)
    for i, row in enumerate(M):
        for j, x in enumerate(row):
            if x > b[0]:
                b = (x, i, j)
    n_max = sum(1 for row in M for x in row if x == b[0])
    return b, n_max


def show_wfg(role, path, nodes, patch_abs):
    d = wfg(path)
    root = L.root_of(path)
    nz = sum(1 for nd in d['node_dicts'].values() if nd['weight'] > 0)
    print('    %s WFG root=%d  nodes=%d  nodes with weight>0: %d%s | root line: %s' % (role, root, len(d['nodes']), nz,
          '  (ALL WEIGHTS 0)' if nz == 0 else '', text(path, root) if root != -1 else 'FULL GRAPH (root -1)'))
    on_patch = sorted(set(l for nd in d['node_dicts'].values() for l in nd['blines']) & patch_abs)
    print('      patch lines inside this WFG: %s' % (on_patch if on_patch else 'none'))
    for nid, nd in d['node_dicts'].items():
        if set(nd['blines']) & patch_abs:
            print('      patch node %s: %d lines, vector sum %d, weight %.3f' % (nid, len(nd['blines']), sum(nd['blk_vector']), nd['weight']))
    nds = sorted(d['node_dicts'].items(), key=lambda kv: -kv[1]['weight'])[:nodes]
    for nid, nd in nds:
        if nd['weight'] <= 0:
            continue
        code = ' ; '.join(text(path, l) for l in nd['blines'])[:110]
        mark = ' [PATCH]' if set(nd['blines']) & patch_abs else ''
        print('      node %-3s w=%.3f lines=%s%s\n          code: %s\n          vec : %s' % (nid, nd['weight'], nd['blines'], mark, code, vec(nd['blk_vector'])))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('cve'); ap.add_argument('version'); ap.add_argument('--nodes', type=int, default=3)
    a = ap.parse_args()
    vl, pl = L.patch_lines(a.cve)
    vdir = os.path.join(L.DATA, 'vuln', a.cve)
    vtxt = [l.strip() for l in open(os.path.join(vdir, 'V.c'), errors='replace').read().split('\n')]
    ptxt = [l.strip() for l in open(os.path.join(vdir, 'P.c'), errors='replace').read().split('\n')]
    meta = L.read_meta(a.cve)
    vs, ps = L.start_line(meta['v_func_file']), L.start_line(meta['p_func_file'])
    print('=' * 100)
    print('%s  T=%s  function=%s' % (a.cve, a.version, meta.get('function', '?')))
    print('patch V->P: V lines touched:')
    for l in sorted(vl):
        print('   V%-5d %s' % (l, vtxt[l - vs]))
    print('patch V->P: P lines touched:')
    for l in sorted(pl):
        print('   P%-5d %s' % (l, ptxt[l - ps]))
    for config in ('ASW_fix', 'ASW_fix_diff'):
        r = load(config, a.cve, a.version)
        print('\n--- %s: sim_v=%.3f sim_p=%.3f blind=%s  #T=%d #V=%d #P=%d' % (
            config, r['sim_v'], r['sim_p'], r.get('blind', 0), len(r['T_wfg']), len(r['V_wfg']), len(r['P_wfg'])))
        if config == 'ASW_fix_diff':
            print('    V all=%d V\'=%d | P all=%d P\'=%d' % (len(r['V_wfg_all']), len(r['V_wfg']), len(r['P_wfg_all']), len(r['P_wfg'])))
        for role, key, mk, patch_abs in (('V', 'V_wfg', 'M_V', vl), ('P', 'P_wfg', 'M_P', pl)):
            M = r[mk]
            (mx, i, j), nmax = best(M)
            other = [(ti, vj) for ti, row in enumerate(M) for vj, x in enumerate(row) if x == mx]
            hits = [c for c in other if wfg_hits(r[key][c[1]], patch_abs)]
            n_patch = len(hits)
            print('  max sim(T,%s)=%.3f reached by %d of %d cells; cells whose %s WFG contains a patch line: %d' % (
                role, mx, nmax, len(M) * len(M[0]) if M and M[0] else 0, role, n_patch))
            print('  tied cells (T root - %s root): %s' % (role, ', '.join('%d-%d%s%s' % (L.root_of(r['T_wfg'][ti]), L.root_of(r[key][vj]),
                  '*' if (ti, vj) in hits else '', 'Z' if (allzero(r['T_wfg'][ti]) or allzero(r[key][vj])) else '') for ti, vj in other[:12])) + (' ...' if len(other) > 12 else '') + '   (* = contains patch line, Z = T or %s WFG has all weights 0)' % role)
            nz_vals = [x for ti, row in enumerate(M) for vj, x in enumerate(row)
                       if not (allzero(r['T_wfg'][ti]) or allzero(r[key][vj]))]
            print('  diagnostic only (not a score): max over cells with NO all-zero-weight WFG = %s; all-zero cells: %d of %d' % (
                '%.3f' % max(nz_vals) if nz_vals else 'n/a', sum(1 for ti, row in enumerate(M) for vj in range(len(row))
                if (allzero(r['T_wfg'][ti]) or allzero(r[key][vj]))), len(M) * len(M[0]) if M and M[0] else 0))
            i, j = hits[0] if hits else other[0]
            print('  shown cell (prefers one with a patch line): T idx %d, %s idx %d' % (i, role, j))
            show_wfg('T', r['T_wfg'][i], a.nodes, set())
            show_wfg(role, r[key][j], a.nodes, patch_abs)
    print()


def allzero(path):
    return all(nd['weight'] <= 0 for nd in wfg(path)['node_dicts'].values())


def wfg_hits(path, patch_abs):
    d = wfg(path)
    return bool(set(l for nd in d['node_dicts'].values() for l in nd['blines']) & patch_abs)


if __name__ == '__main__':
    main()
