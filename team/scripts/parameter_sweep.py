#!/usr/bin/env python3
"""Sequential, isolated sensitivity pilot using the committed V/P CFGs for one CVE.

This is a V-to-P WFG similarity proxy, not a 139-pair F1 sweep. The committed demo
contains V/P CFGs but no T CFGs, so it cannot regenerate the full detection dataset.
"""
import csv
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TEAM = os.path.join(ROOT, 'team')
OUT = os.path.join(ROOT, 'results')
LOGS = os.path.join(ROOT, 'logs')
CVE = 'CVE-2015-1792'
SETTINGS = [
    ('default', 5, 5, .85, .85),
    ('depth_1', 1, 1, .85, .85),
    ('depth_3', 3, 3, .85, .85),
    ('depth_7', 7, 7, .85, .85),
    ('ratio_050', 5, 5, .50, .50),
    ('ratio_070', 5, 5, .70, .70),
    ('ratio_095', 5, 5, .95, .95),
]


def log(f, s):
    print(s, flush=True)
    f.write(s + '\n')
    f.flush()


def svg(path, rows):
    width, height = 900, 470
    left, right, top, bottom = 70, 30, 45, 70
    plot_w, plot_h = width-left-right, height-top-bottom
    vals = [float(r['mean_vp_similarity']) for r in rows]
    points = []
    for i, v in enumerate(vals):
        x = left + (plot_w * i / max(1, len(vals)-1))
        y = top + plot_h * (1-v)
        points.append((x, y))
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">' % (width,height,width,height),
             '<rect width="100%" height="100%" fill="white"/>',
             '<text x="%d" y="25" font-size="18">Figure 9 pilot: mean sim(V,P) vs WFG parameter</text>' % left]
    for tick in range(0, 11, 2):
        y = top + plot_h*(1-tick/10.0)
        parts += ['<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#ddd"/>' % (left,y,width-right,y),
                  '<text x="25" y="%.1f" font-size="12">%.1f</text>' % (y+4,tick/10.0)]
    parts.append('<polyline fill="none" stroke="#2457a7" stroke-width="3" points="%s"/>' % ' '.join('%.1f,%.1f' % p for p in points))
    for (x,y),r in zip(points,rows):
        parts.append('<circle cx="%.1f" cy="%.1f" r="5" fill="#d64b32"/><text x="%.1f" y="%.1f" font-size="11" text-anchor="middle">%s</text>' % (x,y,x,top+plot_h+22,r['setting']))
    parts += ['<text x="%d" y="%d" font-size="13">Sequential settings (depth and ratio varied one at a time)</text>' % (left,height-15), '</svg>']
    with open(path,'w',encoding='utf-8') as f: f.write('\n'.join(parts))


def container_command(container, cmd, cwd, env):
    def mapped(s):
        if isinstance(s, str) and (s == ROOT or s.startswith(ROOT + os.sep)):
            return '/work' + s[len(ROOT):]
        return s
    full = ['docker', 'exec', '-w', mapped(cwd)]
    for key, value in sorted(env.items()):
        if key.startswith('VD_') or key in ('PYTHONDONTWRITEBYTECODE','PYTHONPATH'):
            if key == 'PYTHONPATH':
                value=os.pathsep.join(mapped(p) for p in value.split(os.pathsep))
            else:
                value=mapped(value)
            full += ['-e', '%s=%s' % (key, value)]
    full += [container] + [mapped(x) for x in cmd]
    return full


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--container', default='', help='run Python 2 subprocesses via docker exec in an already prepared container')
    args=ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(LOGS, exist_ok=True)
    log_path = os.path.join(LOGS, 'figure9_parameter_sweep.log')
    with open(log_path, 'w', encoding='utf-8') as logf:
        log(logf, 'VulDetector Figure 9 parameter sensitivity pilot')
        log(logf, 'UTC/local start: ' + time.strftime('%Y-%m-%d %H:%M:%S %z'))
        py2 = shutil.which('python2.7')
        if not py2 and not args.container:
            log(logf, 'BLOCKED: python2.7 not found; source WFGParse/SimCompare is Python 2.7.')
            log(logf, 'No sweep values were run; no measurement or chart was fabricated.')
            return 2
        if args.container:
            py2='python2.7'
            check=subprocess.run(['docker','exec',args.container,'python2.7','-c',
                                  'import numpy, networkx, hungarian; print("Python 2 dependencies OK")'],
                                 stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            log(logf,'CONTAINER DEPENDENCY CHECK\n'+check.stdout.rstrip())
            if check.returncode:
                log(logf,'BLOCKED: Python 2 dependencies unavailable in container.')
                return check.returncode
        vcfg = os.path.join(TEAM, 'data', 'vuln', CVE, 'V.cfg')
        pcfg = os.path.join(TEAM, 'data', 'vuln', CVE, 'P.cfg')
        vsrc = os.path.join(TEAM, 'data', 'vuln', CVE, 'V.c')
        psrc = os.path.join(TEAM, 'data', 'vuln', CVE, 'P.c')
        for p in (vcfg, pcfg, vsrc, psrc):
            if not os.path.isfile(p):
                log(logf, 'BLOCKED: required committed V/P input missing: ' + p)
                return 2
        meta = {}
        with open(os.path.join(TEAM,'data','vuln',CVE,'meta.txt'),encoding='utf-8') as f:
            for line in f:
                if '=' in line:
                    k,v=line.rstrip('\n').split('=',1); meta[k]=v
        vname, pname = meta.get('v_func_file',''), meta.get('p_func_file','')
        if not re.search(r'#\d+\.c$',vname) or not re.search(r'#\d+\.c$',pname):
            log(logf,'BLOCKED: meta.txt lacks function filenames with start-line numbers.')
            return 2
        scratch = tempfile.mkdtemp(prefix='_figure9_sweep_work_', dir=OUT)
        rows = []
        for name, pd, sd, pr, sr in SETTINGS:
            run_dir = os.path.join(scratch, name)
            os.makedirs(run_dir, exist_ok=True)
            generated = os.path.join(run_dir, 'wfg')
            os.makedirs(generated, exist_ok=True)
            srcdir = os.path.join(run_dir,'src')
            os.makedirs(srcdir,exist_ok=True)
            vstage,pstage=os.path.join(srcdir,os.path.basename(vname)),os.path.join(srcdir,os.path.basename(pname))
            shutil.copyfile(vsrc,vstage); shutil.copyfile(psrc,pstage)
            env = os.environ.copy()
            env.update({'VD_PRED_DEPTH': str(pd), 'VD_SUCC_DEPTH': str(sd),
                        'VD_PRED_RATIO': str(pr), 'VD_SUCC_RATIO': str(sr),
                        'VD_USE_WEIGHT': '1', 'VD_FIX_SLICING': '1',
                        'VD_KEYWORDS': os.path.join(TEAM, 'data', 'keywords.txt'),
                        'VD_WFG_DIR': generated + os.sep, 'PYTHONDONTWRITEBYTECODE': '1',
                        'PYTHONPATH': os.path.join(ROOT,'WFGParse') + os.pathsep +
                                       os.path.join(ROOT,'SenLocate') + os.pathsep + ROOT})
            log(logf, 'SETTING %s depth=(%d,%d) ratio=(%.2f,%.2f); isolated cwd=%s' % (name,pd,sd,pr,sr,run_dir))
            for role, cfg, src in (('V',vcfg,vstage),('P',pcfg,pstage)):
                cmd = [py2, os.path.join(ROOT,'WFGParse','code2graph.py'), cfg, src, '-1']
                log(logf, 'CMD ' + ' '.join(cmd))
                actual=container_command(args.container,cmd,run_dir,env) if args.container else cmd
                p = subprocess.run(actual, cwd=None if args.container else run_dir, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                log(logf, '--- %s generation output (exit %d) ---\n%s' % (role,p.returncode,p.stdout.rstrip()))
                if p.returncode:
                    log(logf, 'FAILED: WFG generation; stopping sweep.')
                    return p.returncode
            files = sorted(os.listdir(generated))
            vfiles = [os.path.join(generated,x) for x in files if x.startswith('V.cfg_')]
            pfiles = [os.path.join(generated,x) for x in files if x.startswith('P.cfg_')]
            sims = []
            for vf in vfiles:
                for pf in pfiles:
                    cmd = [py2, os.path.join(ROOT,'SimCompare','cfgcmp.py'), vf, pf]
                    actual=container_command(args.container,cmd,run_dir,env) if args.container else cmd
                    p = subprocess.run(actual, cwd=None if args.container else run_dir, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    log(logf, 'CMD ' + ' '.join(actual))
                    log(logf, p.stdout.rstrip())
                    if p.returncode:
                        log(logf, 'FAILED: comparison; stopping sweep.')
                        return p.returncode
                    for line in p.stdout.splitlines():
                        if 'Similarity of two WFGs:' in line:
                            sims.append(float(line.rsplit(':',1)[1].strip()))
            if not sims:
                log(logf, 'FAILED: no comparable WFG pair produced.')
                return 2
            rows.append({'setting':name,'pred_depth':pd,'succ_depth':sd,'pred_ratio':pr,'succ_ratio':sr,
                         'n_v_wfg':len(vfiles),'n_p_wfg':len(pfiles),'n_pairs':len(sims),
                         'mean_vp_similarity':'%.3f' % (sum(sims)/len(sims)),
                         'min_vp_similarity':'%.3f' % min(sims),
                         'max_vp_similarity':'%.3f' % max(sims)})
            log(logf, 'RESULT %s mean/min/max sim(V,P)=%.3f/%.3f/%.3f pairs=%d' %
                (name,sum(sims)/len(sims),min(sims),max(sims),len(sims)))
        csv_path = os.path.join(OUT,'figure9_parameter_sweep.csv')
        with open(csv_path,'w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
        svg(os.path.join(OUT,'figure9_parameter_sweep.svg'),rows)
        log(logf,'Wrote '+csv_path)
        log(logf,'Wrote '+os.path.join(OUT,'figure9_parameter_sweep.svg'))
        log(logf,'SCOPE: this is a single-CVE V-to-P similarity proxy, not dataset-level P/R/F1.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
