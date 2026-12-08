import csv
import json
from collections import Counter
from pathlib import Path
import unittest

DATA = Path(__file__).resolve().parents[2] / "data"


def rows(name):
    with (DATA / name).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


class EvidenceTests(unittest.TestCase):
    def test_run_counts_and_provenance(self):
        rs = rows("historical-runs.csv")
        self.assertEqual(len(rs), 23)
        self.assertEqual(len([r for r in rs if r["case"] != "static"]), 21)
        self.assertEqual(len({r["run_id"] for r in rs}), 23)
        for r in rs:
            self.assertEqual(r["run_status"], "passed")
            self.assertRegex(r["source_host_record_sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(r["source_result_sha256"], r"^[0-9a-f]{64}$")

    def test_observed_alerts_reconcile(self):
        rs = {r["run_id"]: r for r in rows("historical-runs.csv")}
        alerts = rows("observed-alerts.csv")
        self.assertEqual(len(alerts), 24)
        for rid in ("R04", "R23"):
            selected = [a for a in alerts if a["run_id"] == rid]
            self.assertEqual(Counter(a["rule"] for a in selected),
                             json.loads(rs[rid]["relevant_rule_counts"]))
            self.assertTrue(all(a["attribution_matches_workload"] == "true" for a in selected))
        self.assertEqual(len({a["anonymized_file"] for a in alerts if a["run_id"] == "R23"}), 13)

    def test_missing_loss_not_zero(self):
        rs = {r["run_id"]: r for r in rows("historical-runs.csv")}
        self.assertEqual(rs["R15"]["reported_loss_or_errors"], "")
        self.assertEqual(rs["R17"]["reported_loss_or_errors"], "")

    def test_static_counts(self):
        rs = rows("static-checks.csv")
        self.assertEqual(sum(int(r["files_scanned"]) for r in rs if r["case"] != "positive-control"), 20)
        self.assertTrue(all(r["matches"] == "0" for r in rs if r["case"] != "positive-control"))
        self.assertEqual(sum(int(r["matches"]) for r in rs if r["case"] == "positive-control"), 1)
