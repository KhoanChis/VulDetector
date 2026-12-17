import csv
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
HEADER = "cve,version,sim_v,sim_p,time_s\n"
ROWS = (
    "FAKE-A,1,1,0,0.1\n"
    "FAKE-A,2,0,1,0.2\n"
    "FAKE-B,1,1,0,0.3\n"
    "FAKE-B,2,0,1,0.4\n"
    "FAKE-C,2,0,0,0.5\n"
)


class VuddyImportTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.input = self.root / "vuddy.csv"
        self.scores = self.root / "scores.csv"
        self.labels = HERE / "fake/labels.csv"
        original = (HERE / "fake/scores.csv").read_text(encoding="utf-8")
        self.original = original + original.splitlines()[1].replace("vd,A", "token,default") + "\n"
        self.scores.write_text(self.original, encoding="utf-8")

    def run_import(self, data, *options):
        self.input.write_text(data, encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "baselines/vuddy.py"), "--input",
             str(self.input), "--labels", str(self.labels), "--scores", str(self.scores),
             *options], capture_output=True, text=True,
        )

    def test_import_is_order_independent_and_works_with_c1(self):
        # Populate C2 coverage so C1 can evaluate all three methods together.
        lines = self.original.splitlines()
        with self.scores.open("a", encoding="utf-8") as stream:
            stream.writelines(row.replace("vd,A", "token,default") + "\n"
                              for row in lines[2:-1])
        other_rows = self.scores.read_text(encoding="utf-8").splitlines()
        result = self.run_import(HEADER + ROWS)
        self.assertEqual(result.returncode, 0, result.stderr)
        first = self.scores.read_bytes()
        result = self.run_import(HEADER + "\n".join(reversed(ROWS.splitlines())) + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.scores.read_bytes(), first)
        self.assertEqual(self.scores.read_text(encoding="utf-8").splitlines()[:len(other_rows)],
                         other_rows)
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "eval.py"), "--labels", str(self.labels),
             "--scores", str(self.scores), "--out-dir", str(self.root)],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        with (self.root / "metrics.csv").open(newline="", encoding="utf-8") as stream:
            rows = [row for row in csv.DictReader(stream) if row["method"] == "vuddy"]
        self.assertEqual({row["rule"] for row in rows}, {"noP", "withP"})
        for row in rows:
            self.assertEqual((row["f1"], row["threshold"]), ("1.0", "0.5"))

    def test_invalid_inputs_preserve_existing_scores(self):
        before = self.scores.read_bytes()
        cases = {
            "must each be 0 or 1": HEADER + ROWS.replace(",1,0,", ",0.5,0,", 1),
            "duplicate score pair": HEADER + ROWS + ROWS.splitlines()[0] + "\n",
            "missing 1 score pairs": HEADER + ROWS.split("FAKE-C,2")[0],
            "missing columns": HEADER.replace("sim_v", "unknown") + ROWS,
            "no VUDDY scores": HEADER,
            "unknown pair": HEADER + ROWS.replace("FAKE-A", "FAKE-Z"),
            "no target function": HEADER + ROWS.replace("FAKE-C,2", "FAKE-C,1"),
            "time_s must be finite": HEADER + ROWS.replace("0.1", "NaN"),
        }
        for error, data in cases.items():
            with self.subTest(error=error):
                result = self.run_import(data)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(error, result.stderr)
                self.assertEqual(self.scores.read_bytes(), before)
