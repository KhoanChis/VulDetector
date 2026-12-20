# python2: per-function matched-line count using the ORIGINAL SenLocate/sensitive_parse.py (reference for keyword_coverage.py)
# usage (run from team/): VD_KEYWORDS=<file or unset> python2.7 scripts/keyword_coverage_py2.py <func_dir> > out.tsv
import os, sys
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'SenLocate'))
import sensitive_parse
d = sys.argv[1]
for f in sorted(os.listdir(d)):
    print '%s\t%d' % (f, len(sensitive_parse.extract_sensitive_keywords(os.path.join(d, f))))
