#!/usr/bin/env python3
"""Sequential full-data WFG depth/decay sweep and in-sample P/R/F1 evaluation.

The original analyzer remains Python 2.7. This Python 3 driver starts one run_vd
process at a time, gives every setting isolated caches/work/matrix tags, and uses
eval.py on all eligible rows from team/data/labels.csv.
"""
import argparse
import csv
import math
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEAM = ROOT / 'team'
DATA = TEAM / 'data'
RESULTS = ROOT / 'results'
LOGS = ROOT / 'logs'
CONFIG = 'ASW_fix_diff'


def emit(stream, message):
    line = str(message)
    print(line, flush=True)
    stream.write(line + '\n')
    stream.flush()


def read_csv(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def repo_to_container(path):
    path = str(path)
    root = str(ROOT)
    if path == root:
        return '/work'
    if path.startswith(root + os.sep):
        return '/work' + path[len(root):]
    return path


def make_command(args, tag, pred_depth, succ_depth, pred_ratio, succ_ratio,
                 scores, cache, gen_csv, weight_csv, work_dir):
    run_script = str(TEAM / 'scripts' / 'run_vd.py')
    words = [
        'python2.7', run_script,
        '--configs', CONFIG,
        '--keywords', str(DATA / 'keywords.txt'),
        '--dedup', '--jobs', '1', '--tag', tag,
        '--out', str(scores), '--cache', str(cache),
        '--gen-csv', str(gen_csv), '--wc-csv', str(weight_csv),
        '--pred-depth', str(pred_depth), '--succ-depth', str(succ_depth),
        '--pred-ratio', str(pred_ratio), '--succ-ratio', str(succ_ratio),
        '--work-dir', str(work_dir),
    ]
    if args.cves:
        words += ['--cves', args.cves]
    if args.container:
        words = ['docker', 'exec', '-w', '/work', args.container,
                 'python2.7', repo_to_container(run_script)] + [
                    repo_to_container(x) if os.path.isabs(x) else x for x in words[2:]]
        return words
    return words


def plot_svg(path, rows, depths, ratios):
    width, height = 1080, 700
    left, right = 80, 210
    panel_top = [72, 375]
    panel_h = 225
    plot_w = width - left - right
    colors = ['#2457a7', '#d14a32', '#22845a', '#8c52a1', '#bd7e00']
    result = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">' % (width,height,width,height),
        '<rect width="100%%" height="100%%" fill="white"/>',
        '<text x="%d" y="30" font-size="20" font-family="sans-serif">Figure 9 — full-data parameter sweep (%d labeled pairs)</text>' % (left, 139),
    ]
    for panel, rule in enumerate(('noP', 'withP')):
        top = panel_top[panel]
        result.append('<text x="%d" y="%d" font-size="16" font-family="sans-serif">F1 (%s)</text>' % (left, top-16, rule))
        for tick in range(0, 11, 2):
            y = top + panel_h * (1 - tick/10.0)
            result.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#ddd"/>' % (left,y,left+plot_w,y))
            result.append('<text x="%d" y="%.1f" text-anchor="end" font-size="11" font-family="sans-serif">%.1f</text>' % (left-10,y+4,tick/10.0))
        for i, depth in enumerate(depths):
            x = left + (plot_w * i / max(1, len(depths)-1))
            result.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="#aaa"/>' % (x,top,x,top+panel_h))
            result.append('<text x="%.1f" y="%d" text-anchor="middle" font-size="12" font-family="sans-serif">%s</text>' % (x,top+panel_h+20,depth))
        for ri, ratio in enumerate(ratios):
            color = colors[ri % len(colors)]
            chosen = [next(r for r in rows if int(r['pred_depth']) == depth and float(r['pred_ratio']) == ratio and r['rule'] == rule) for depth in depths]
            pts=[]
            for i, row in enumerate(chosen):
                x = left + (plot_w * i / max(1, len(depths)-1))
                y = top + panel_h * (1 - float(row['f1']))
                pts.append((x,y))
            result.append('<polyline fill="none" stroke="%s" stroke-width="3" points="%s"/>' % (color,' '.join('%.1f,%.1f'%p for p in pts)))
            for x,y in pts:
                result.append('<circle cx="%.1f" cy="%.1f" r="4.5" fill="%s"/>'%(x,y,color))
            ly=top+20+ri*25
            result.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="3"/>'%(left+plot_w+25,ly,left+plot_w+55,ly,color))
            result.append('<text x="%d" y="%d" font-size="12" font-family="sans-serif">ratio %.2f</text>'%(left+plot_w+63,ly+4,ratio))
        result.append('<text x="%.1f" y="%d" text-anchor="middle" font-size="12" font-family="sans-serif">depth</text>'%(left+plot_w/2,top+panel_h+42))
    result.append('<text x="%d" y="685" font-size="11" font-family="sans-serif">Threshold is selected in-sample per setting by eval.py; one config: ASW_fix_diff.</text>'%left)
    result.append('</svg>')
    path.write_text('\n'.join(result),encoding='utf-8')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--container', default='', help='running Python 2 container with clang and pinned requirements')
    parser.add_argument('--depths', default='3,5,7')
    parser.add_argument('--ratios', default='0.70,0.85,0.95')
    parser.add_argument('--config', default=CONFIG)
    parser.add_argument('--heartbeat-seconds', type=int, default=60)
    parser.add_argument('--cves', default='', help='optional smoke subset; omit for all labeled pairs')
    args=parser.parse_args()
    if args.config != CONFIG:
        parser.error('this Figure 9 sweep is defined for %s' % CONFIG)
    depths=[int(x) for x in args.depths.split(',') if x]
    ratios=[float(x) for x in args.ratios.split(',') if x]
    if not depths or any(d<1 for d in depths): parser.error('depths must be positive integers')
    if not ratios or any(not 0<r<=1 for r in ratios): parser.error('ratios must be in (0, 1]')
    labels=read_csv(DATA/'labels.csv')
    eligible=[r for r in labels if r['t_present']=='1' and r['label'] in ('0','1')]
    if not eligible: parser.error('no labeled-present rows found')

    if args.container:
        check=['docker','exec',args.container,'sh','-c',
               'python2.7 -c "import numpy,networkx,hungarian" && echo deps_OK && clang --version | head -1']
    else:
        check=['sh','-c','python2.7 -c "import numpy,networkx,hungarian" && echo deps_OK && clang --version | head -1']
    pre=subprocess.run(check,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    if pre.returncode:
        parser.exit(pre.returncode,'Python 2/Clang preflight failed:\n'+pre.stdout)

    run_id=datetime.now().strftime('%Y%m%d_%H%M%S')
    root_out=RESULTS/('figure9_full_'+run_id)
    root_out.mkdir(parents=True,exist_ok=False)
    LOGS.mkdir(parents=True,exist_ok=True)
    master_log=LOGS/('figure9_full_'+run_id+'.log')
    summary=[]
    with master_log.open('w',encoding='utf-8') as master:
        emit(master,'Figure 9 full-data parameter sweep')
        emit(master,'run_id=%s config=%s eligible_pairs=%d depths=%s ratios=%s sequential=true jobs=1' %
             (run_id,args.config,len(eligible),depths,ratios))
        emit(master,'preflight: '+pre.stdout.strip().replace('\n',' | '))
        emit(master,'labels source: %s' % (DATA/'labels.csv'))
        for depth in depths:
            for ratio in ratios:
                name='d%d_r%02d'%(depth,int(round(ratio*100)))
                tag='h9_%s_%s'%(run_id,name)
                setting_dir=root_out/name
                setting_dir.mkdir()
                work_dir=setting_dir/'work'
                cache=setting_dir/'wfg_cache'
                scores=setting_dir/'scores.csv'
                gen_csv=setting_dir/'gen.csv'
                weight_csv=setting_dir/'weight.csv'
                eval_dir=setting_dir/'eval'
                setting_log=LOGS/('figure9_%s.log'%tag)
                runargs=argparse.Namespace(container=args.container,cves=args.cves)
                cmd=make_command(runargs,tag,depth,depth,ratio,ratio,scores,cache,gen_csv,weight_csv,work_dir)
                # Map all repository paths in the container invocation.
                if args.container:
                    cmd=[repo_to_container(x) if os.path.isabs(x) else x for x in cmd]
                emit(master,'START %s depth=%d ratio=%.2f' %(tag,depth,ratio))
                emit(master,'COMMAND '+' '.join(cmd))
                start=time.monotonic()
                with setting_log.open('w',encoding='utf-8') as lf:
                    lf.write('COMMAND '+' '.join(cmd)+'\n'); lf.flush()
                    proc=subprocess.Popen(cmd,cwd=str(ROOT),stdout=lf,stderr=subprocess.STDOUT,text=True)
                    while proc.poll() is None:
                        time.sleep(max(10,args.heartbeat_seconds))
                        elapsed=time.monotonic()-start
                        worker_log=TEAM/'results'/'logs'/('a4_%s_%s.log'%(tag,CONFIG))
                        tail=''
                        if worker_log.exists():
                            try: tail=worker_log.read_text(errors='replace').splitlines()[-1]
                            except (OSError,UnicodeError): pass
                        emit(master,'HEARTBEAT %s elapsed=%.0fs %s'%(tag,elapsed,tail))
                    rc=proc.wait()
                    elapsed=time.monotonic()-start
                    # Include the per-worker detail log in our logs/ artifact.
                    worker_log=TEAM/'results'/'logs'/('a4_%s_%s.log'%(tag,CONFIG))
                    if worker_log.exists():
                        lf.write('\n=== run_vd worker detail ===\n')
                        lf.write(worker_log.read_text(errors='replace'))
                emit(master,'END %s exit=%d elapsed=%.1fs'%(tag,rc,elapsed))
                if rc:
                    parser.exit(rc,'run_vd failed; inspect '+str(setting_log))
                eval_cmd=[sys.executable,str(TEAM/'scripts'/'eval.py'),'--scores',str(scores),
                          '--labels',str(DATA/'labels.csv'),'--out-dir',str(eval_dir)]
                ev=subprocess.run(eval_cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
                with setting_log.open('a',encoding='utf-8') as lf:
                    lf.write('\n=== evaluation ===\n'+ev.stdout)
                emit(master,'EVAL %s rc=%d %s'%(tag,ev.returncode,ev.stdout.strip().replace('\n',' | ')))
                if ev.returncode:
                    parser.exit(ev.returncode,'evaluation failed for '+tag)
                metric_rows=read_csv(eval_dir/'metrics.csv')
                for m in metric_rows:
                    summary.append({'setting':name,'pred_depth':depth,'succ_depth':depth,
                                    'pred_ratio':'%.2f'%ratio,'succ_ratio':'%.2f'%ratio,
                                    'config':CONFIG,'rule':m['rule'],'threshold':m['threshold'],
                                    'n':len(eligible),'tp':m['tp'],'fp':m['fp'],'tn':m['tn'],'fn':m['fn'],
                                    'precision':m['precision'],'recall':m['recall'],'f1':m['f1'],
                                    'accuracy':m['accuracy'],'run_seconds':'%.1f'%elapsed})
        fields=list(summary[0])
        csv_path=root_out/'summary.csv'
        with csv_path.open('w',newline='',encoding='utf-8') as f:
            writer=csv.DictWriter(f,fieldnames=fields); writer.writeheader(); writer.writerows(summary)
        svg_path=root_out/'figure9_parameter_sweep.svg'
        plot_svg(svg_path,summary,depths,ratios)
        emit(master,'WROTE '+str(csv_path))
        emit(master,'WROTE '+str(svg_path))
        emit(master,'SCOPE: %d labeled-present pairs, in-sample thresholds, config %s.'%(len(eligible),CONFIG))
    print('SUMMARY_CSV='+str(csv_path))
    print('FIGURE_SVG='+str(svg_path))
    print('MASTER_LOG='+str(master_log))
    return 0


if __name__=='__main__':
    sys.exit(main())
