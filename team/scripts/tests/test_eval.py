import csv
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


FAKE = Path(__file__).resolve().parent / "fake"
SCRIPT = FAKE.parent.parent / "eval.py"


def read_csv(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.reader(stream))


class EvaluationTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.labels = self.root / "labels.csv"
        self.scores = self.root / "scores.csv"
        self.out = self.root / "results"
        for path in (self.labels, self.scores):
            shutil.copyfile(FAKE / path.name, path)
        self.metrics = self.out / "metrics.csv"
        self.by_version = self.out / "acc_by_version.csv"

    def run_cli(self, *options, error=None):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--labels", str(self.labels), "--scores",
             str(self.scores), "--out-dir", str(self.out), *options],
            cwd=self.root, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, int(error is not None), result.stderr)
        if error:
            self.assertIn(error, result.stderr)
        return result

    def test_fixed_threshold_matches_hand_calculation(self):
        result = self.run_cli("--threshold", "0.85")
        self.assertEqual(read_csv(self.metrics), read_csv(FAKE / "expected_metrics.csv"))
        self.assertIn("excluded t_present=0: 1", result.stdout)
        self.assertIn("excluded label=NA with t_present=1: 1", result.stdout)
        self.assertEqual(read_csv(self.by_version), [
            ["method", "config", "rule", "split", "threshold", "version", "n", "accuracy"],
            ["vd", "A", "noP", "all", "0.85", "1", "2", "1.0"],
            ["vd", "A", "noP", "all", "0.85", "2", "2", "0.5"],
            ["vd", "A", "withP", "all", "0.85", "1", "2", "0.5"],
            ["vd", "A", "withP", "all", "0.85", "2", "2", "1.0"],
        ])

    def test_sweep_picks_smallest_tied_threshold(self):
        self.run_cli()
        self.assertEqual([row[4] for row in read_csv(self.metrics)[1:]], ["0.61", "0.61"])
        self.assertEqual({row[4] for row in read_csv(self.by_version)[1:]}, {"0.61"})

    def test_no_positive_predictions(self):
        result = self.run_cli("--threshold", "1")
        self.assertIn("precision is undefined", result.stderr)
        self.assertIn("f1 is undefined", result.stderr)
        for row in read_csv(self.metrics)[1:]:
            self.assertEqual(row[5:], ["0", "0", "2", "2", "NaN", "0.0", "NaN", "0.5"])

    def test_single_class(self):
        original = self.labels.read_text(encoding="utf-8")
        for old, new in (("1", "0"), ("0", "1")):
            with self.subTest(label=new):
                labels = original.replace(f",1,{old},fixture", f",1,{new},fixture")
                self.labels.write_text(labels, encoding="utf-8")
                result = self.run_cli("--threshold", "0.85")
                row = read_csv(self.metrics)[1]
                if new == "0":
                    self.assertEqual(row[10], "NaN")
                    self.assertIn("recall is undefined", result.stderr)
                else:
                    self.assertEqual(row[12], "0.75")

    def test_batch_is_repeatable_and_preserves_inputs(self):
        labels = ["cve,version,t_present,label,how,checker"]
        scores = ["method,config,cve,version,sim_v,sim_p,n_wfg_t,time_s"]
        for cve in range(25):
            for version in range(6):
                if cve == 24:
                    labels.append(f"FAKE-{cve},{version},{version % 2},NA,fixture,test")
                    continue
                label = (cve + version) % 2
                labels.append(f"FAKE-{cve},{version},1,{label},fixture,test")
                for method, config in (("vd", "A"), ("vd", "AS"), ("token", "default")):
                    sim_v, sim_p = (0.9, 0.7) if label else (0.6, 0.8)
                    scores.append(f"{method},{config},FAKE-{cve},{version},{sim_v},{sim_p},1,0")

        previous = None
        for reverse in (False, False, True):
            for path, lines in ((self.labels, labels), (self.scores, scores)):
                data = [lines[0], *reversed(lines[1:])] if reverse else lines
                path.write_text("\n".join(data) + "\n", encoding="utf-8-sig")
            inputs = [path.read_bytes() for path in (self.labels, self.scores)]
            self.run_cli()
            self.assertEqual(inputs, [path.read_bytes() for path in (self.labels, self.scores)])
            current = self.metrics.read_bytes(), self.by_version.read_bytes()
            if previous is not None:
                self.assertEqual(current, previous)
            previous = current
        overall = read_csv(self.metrics)[1:]
        versions = read_csv(self.by_version)[1:]
        self.assertEqual(len(overall), 6)
        self.assertEqual(len(versions), 36)
        for row in overall:
            self.assertEqual(row[4:], [
                "0.61" if row[2] == "noP" else "0.5",
                "72", "0", "72", "0", "1.0", "1.0", "1.0", "1.0",
            ])
        self.assertTrue(all(row[-2:] == ["24", "1.0"] for row in versions))

    def test_invalid_scores_leave_existing_outputs_intact(self):
        self.run_cli()
        before = self.metrics.read_bytes(), self.by_version.read_bytes()
        original = self.scores.read_text(encoding="utf-8")
        lines = original.splitlines()
        cases = [
            ("", "missing columns"),
            (lines[0], "at least one score group"),
            (original.replace("sim_p", "sim_v", 1), "duplicate column names"),
            (original.replace("sim_p", "unknown", 1), "missing columns: sim_p"),
            (original + lines[1] + "\n", "duplicate score key"),
            ("\n".join(lines[:-1]), "missing 1 eligible score pairs"),
            (original.replace("FAKE-A", "FAKE-Z", 1), "missing label key"),
            (original.replace(",1,0\n", ",1\n", 1), "row length differs"),
            (original.replace("vd,A", "vd,", 1), "empty method/config"),
            (original + original.replace("vd,A", "vd,AS").splitlines()[1],
             "missing 3 eligible score pairs"),
        ]
        cases.extend((original.replace("0.85", value, 1), "invalid similarity")
                     for value in ("NaN", "inf", "-0.1", "1.01", ""))
        for value, error in cases:
            with self.subTest(error=error, value=value):
                self.scores.write_text(value, encoding="utf-8")
                self.run_cli(error=error)
                self.assertEqual(before, (self.metrics.read_bytes(), self.by_version.read_bytes()))

    def test_invalid_labels(self):
        original = self.labels.read_text(encoding="utf-8")
        cases = [
            (original + original.splitlines()[1] + "\n", "duplicate label key"),
            (original.replace(",1,1,fixture", ",1,2,fixture", 1), "invalid t_present or label"),
            (original.replace(",1,1,fixture", ",2,1,fixture", 1), "invalid t_present or label"),
            (original.replace(",1,1,fixture", ",1,NA,fixture")
             .replace(",1,0,fixture", ",1,NA,fixture"),
             "requires eligible labels"),
        ]
        for value, error in cases:
            with self.subTest(error=error, value=value):
                self.labels.write_text(value, encoding="utf-8")
                self.run_cli(error=error)

    def test_invalid_output_destination(self):
        self.out.mkdir()
        self.metrics.write_bytes(b"previous output")
        self.by_version.mkdir()
        self.run_cli(error="output destination is not a file")
        self.assertEqual(self.metrics.read_bytes(), b"previous output")

    def test_default_paths_are_relative_to_script(self):
        team = self.root / "checkout" / "team"
        for folder in ("scripts", "data", "results"):
            (team / folder).mkdir(parents=True)
        script = team / "scripts" / "eval.py"
        shutil.copyfile(SCRIPT, script)
        shutil.copyfile(self.labels, team / "data" / "labels.csv")
        shutil.copyfile(self.scores, team / "results" / "scores.csv")
        result = subprocess.run(
            [sys.executable, str(script)], cwd=self.root, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((team / "results" / "metrics.csv").is_file())
        self.assertTrue((team / "results" / "acc_by_version.csv").is_file())
