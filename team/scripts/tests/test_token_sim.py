import csv
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[1]


class TokenBaselineTest(unittest.TestCase):
    def test_cli_scores_selected_functions_and_preserves_other_methods(self):
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp)
            vuln = data / "vuln" / "FAKE-A"
            vuln.mkdir(parents=True)
            (vuln / "V.c").write_text("int f(int a) { return a + 1; }", encoding="utf-8")
            (vuln / "P.c").write_text("void g(void) {}", encoding="utf-8")
            targets = (
                ("test1", "int f(int a) { return a + 1; }"),
                ("test2", "void h(void) {}"),
            )
            for version, source in targets:
                folder = data / "func" / version
                folder.mkdir(parents=True)
                (folder / "example.c#small#f#10.c").write_text(source, encoding="utf-8")
            (data / "dataset.csv").write_text(
                "cve,src_file,function\nFAKE-A,src/example.c,f\n", encoding="utf-8",
            )
            labels = data / "labels.csv"
            labels.write_text(
                "cve,version,t_present,label,how,checker\n"
                "FAKE-A,test1,1,1,fixture,test\nFAKE-A,test2,1,0,fixture,test\n"
                "FAKE-A,test3,0,NA,fixture,test\n",
                encoding="utf-8",
            )
            scores = data / "scores.csv"
            original = (
                "method,config,cve,version,sim_v,sim_p,n_wfg_t,time_s\n"
                "vd,A,FAKE-A,test1,1,0,1,0\nvd,A,FAKE-A,test2,0,1,1,0\n"
            )
            scores.write_text(original, encoding="utf-8")
            command = [sys.executable, "-B", str(SCRIPTS / "baselines/token_sim.py"),
                       "--data-dir", temp, "--scores", str(scores)]
            for _ in range(2):
                subprocess.run(command, check=True, capture_output=True, text=True)
            with scores.open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 4)
            self.assertEqual(scores.read_text(encoding="utf-8").splitlines()[:3],
                             original.splitlines())
            self.assertEqual([(row["method"], row["config"]) for row in rows[2:]],
                             [("token", "default")] * 2)
            self.assertEqual(float(rows[2]["sim_v"]), 1)
            self.assertEqual(float(rows[3]["sim_p"]), 1)
            self.assertLess(float(rows[2]["sim_p"]), 0.65)
            self.assertLess(float(rows[3]["sim_v"]), 0.65)
            subprocess.run(
                [sys.executable, "-B", str(SCRIPTS / "eval.py"), "--scores", str(scores),
                 "--labels", str(labels), "--out-dir", temp],
                check=True, capture_output=True, text=True,
            )
            with (data / "metrics.csv").open(newline="", encoding="utf-8") as stream:
                metrics = list(csv.DictReader(stream))
            self.assertEqual(len(metrics), 4)
            self.assertTrue(all(float(row["f1"]) == 1 for row in metrics))

            before = scores.read_bytes()
            (vuln / "P.c").unlink()
            error = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(error.returncode, 1)
            self.assertIn("FAKE-A/test1", error.stderr)
            self.assertIn("P.c", error.stderr)
            self.assertEqual(scores.read_bytes(), before)
