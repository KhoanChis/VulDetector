#!/usr/bin/env python3
"""B1: fetch CWE ids for the CVEs in candidates.csv from the NVD API 2.0.

Output (team/data/cwe_nvd.csv): cve, cwe_primary, cwe_all, nvd_last_modified, source_url, accessed
 - cwe_primary: weakness with type "Primary" from nvd@nist.gov; "?" if NVD lists none
 - cwe_all: every CWE value NVD lists, ';'-joined (includes NVD-CWE-Other / NVD-CWE-noinfo)
Exit 1 if a CVE could not be fetched (rows = CVEs is checked at the end).
"""
import csv
import json
import sys
import time
import urllib.request
import urllib.error

API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=%s"


def fetch(cve, tries=5):
    url = API % cve
    for k in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "course-project-client"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return url, json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503):
                time.sleep(15 * (k + 1))
                continue
            raise
        except urllib.error.URLError:
            time.sleep(10)
    raise RuntimeError("cannot fetch " + cve)


def main():
    cand, out, date = sys.argv[1:4]
    cves = [r["cve"] for r in csv.DictReader(open(cand, encoding="utf-8"))]
    rows = []
    for i, c in enumerate(cves):
        url, j = fetch(c)
        vs = j.get("vulnerabilities", [])
        if len(vs) != 1:
            print("FAIL: %s returned %d records" % (c, len(vs)), file=sys.stderr)
            sys.exit(1)
        cv = vs[0]["cve"]
        ws = cv.get("weaknesses", [])
        allv, prim = [], []
        for w in ws:
            for d in w.get("description", []):
                if d["value"] not in allv:
                    allv.append(d["value"])
                if w.get("type") == "Primary" and w.get("source") == "nvd@nist.gov" \
                        and d["value"] not in prim:
                    prim.append(d["value"])
        rows.append([c, ";".join(prim) or "?", ";".join(allv) or "?",
                     cv.get("lastModified", "?"), url, date])
        print("%d/%d %s %s" % (i + 1, len(cves), c, rows[-1][1]), flush=True)
        time.sleep(7)  # NVD: 5 requests / 30 s without an API key
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["cve", "cwe_primary", "cwe_all", "nvd_last_modified", "source_url", "accessed"])
        w.writerows(rows)
    if len(rows) != len(cves):
        print("FAIL: rows != cves", file=sys.stderr)
        sys.exit(1)
    print("OK wrote %d rows -> %s" % (len(rows), out))


if __name__ == "__main__":
    main()
