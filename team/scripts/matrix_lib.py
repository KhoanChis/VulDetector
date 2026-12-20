# Helpers shared by show_sim_matrix.py / summarize_scores.py (python3, read-only analysis of A4 outputs).
import ast, csv, difflib, glob, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
DATA = os.path.join(TEAM, 'data')
RESULTS = os.path.join(TEAM, 'results')


def load_rec(config, cve, version):
    with open(os.path.join(RESULTS, 'matrix', config, '%s__%s.json' % (cve, version))) as fd:
        return json.load(fd)


def read_meta(cve):
    meta = {}
    with open(os.path.join(DATA, 'vuln', cve, 'meta.txt')) as fd:
        for line in fd:
            if '=' in line:
                k, v = line.rstrip('\n').split('=', 1)
                meta[k] = v
    return meta


def start_line(func_file_name):
    return int(func_file_name[:-2].split('#')[-1])


def root_of(wfg_path):
    return int(os.path.basename(wfg_path).rsplit('_', 1)[-1])


def staged_source(wfg_path):
    """Path of the staged function file (carries the start line) that produced this WFG."""
    d = os.path.dirname(wfg_path)                      # <cache>/<cfg_kw>/<role>/<key>
    key_dir = os.path.relpath(d, os.path.dirname(os.path.dirname(d)))
    src_dir = os.path.join(os.path.dirname(os.path.dirname(d)), 'src', key_dir)
    base = os.path.basename(wfg_path).rsplit('_', 1)[0]
    if base in ('V.cfg', 'P.cfg'):
        cands = glob.glob(os.path.join(src_dir, '*.c'))
    else:
        fpart, func = base.split('#', 1)
        cands = glob.glob(os.path.join(glob.escape(src_dir), glob.escape(fpart) + '#small#' + glob.escape(func) + '#*.c'))
    if len(cands) != 1:
        raise RuntimeError('cannot find staged source for %s: %r' % (wfg_path, cands))
    return cands[0]


_src_cache = {}


def source_line(wfg_path):
    """Text of the root line of a WFG (None for full graphs, root -1)."""
    root = root_of(wfg_path)
    if root == -1:
        return None
    src = staged_source(wfg_path)
    if src not in _src_cache:
        with open(src, errors='replace') as fd:
            _src_cache[src] = fd.read().split('\n')
    idx = root - start_line(os.path.basename(src))
    return _src_cache[src][idx].strip()


def wfg_blines(wfg_path):
    with open(wfg_path) as fd:
        d = ast.literal_eval(fd.readline())
    lines = set()
    for nd in d['node_dicts'].values():
        lines.update(nd['blines'])
    return lines


def patch_lines(cve):
    """(V lines touched by the patch, P lines touched by the patch), absolute numbering of each file.
    replace/delete -> V lines; replace/insert -> P lines; a pure insertion marks the two neighbours in V,
    a pure deletion marks the two neighbours in P."""
    meta = read_meta(cve)
    vdir = os.path.join(DATA, 'vuln', cve)
    v = [l.strip() for l in open(os.path.join(vdir, 'V.c'), errors='replace').read().split('\n')]
    p = [l.strip() for l in open(os.path.join(vdir, 'P.c'), errors='replace').read().split('\n')]
    vs, ps = start_line(meta['v_func_file']), start_line(meta['p_func_file'])
    vl, pl = set(), set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, v, p, autojunk=False).get_opcodes():
        if tag == 'equal':
            continue
        if tag in ('replace', 'delete'):
            vl.update(vs + i for i in range(i1, i2))
        if tag in ('replace', 'insert'):
            pl.update(ps + j for j in range(j1, j2))
        if tag == 'insert':
            vl.update([vs + i1 - 1, vs + i1])
        if tag == 'delete':
            pl.update([ps + j1 - 1, ps + j1])
    return vl, pl
