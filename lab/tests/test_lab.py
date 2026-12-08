import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stand import prepare, run, EXPECTED
from verify import verify, read_ndjson, FALCO_RULE


class LabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def manifest(self, case="write"):
        return run(prepare(self.root / case), case)

    def events(self, manifest, sensor):
        result = []
        for kind, names in (("550", manifest["modified"]), ("554", manifest["added"])):
            for name in names:
                path = str(Path(manifest["directory"]) / name)
                if sensor == "falco":
                    result.append({"time": manifest["started_at"], "rule": FALCO_RULE,
                                   "output_fields": {"fd.name": path, "proc.pid": manifest["pid"]}})
                else:
                    result.append({"timestamp": manifest["started_at"], "rule": {"id": kind},
                                   "syscheck": {"path": path, "audit": {"process": {"id": manifest["pid"]}}}})
        return result

    def test_all_real_benign_workloads(self):
        for case, (modified, added) in EXPECTED.items():
            with self.subTest(case=case):
                m = self.manifest(case)
                self.assertEqual(m["modified"], sorted(modified))
                self.assertEqual(m["added"], sorted(added))
                self.assertEqual(m["deleted"], [])
                self.assertEqual(m["output"], "LAB_OK")

    def test_falco_fixture_coverage(self):
        m = self.manifest()
        self.assertTrue(verify(m, self.events(m, "falco"), "falco")["passed"])

    def test_wazuh_who_data_coverage(self):
        m = self.manifest()
        self.assertTrue(verify(m, self.events(m, "wazuh"), "wazuh", True)["passed"])

    def test_missing_event_fails(self):
        m = self.manifest()
        self.assertFalse(verify(m, self.events(m, "wazuh")[1:], "wazuh")["passed"])

    def test_wrong_pid_fails(self):
        m = self.manifest()
        ev = self.events(m, "wazuh")
        ev[0]["syscheck"]["audit"]["process"]["id"] = m["pid"] + 1
        self.assertFalse(verify(m, ev, "wazuh", True)["passed"])

    def test_missing_pid_fails(self):
        m = self.manifest()
        ev = self.events(m, "wazuh")
        ev[0]["syscheck"].pop("audit")
        self.assertFalse(verify(m, ev, "wazuh", True)["passed"])

    def test_background_and_duplicate(self):
        m = self.manifest()
        ev = self.events(m, "falco")
        bg = dict(ev[0], output_fields={"fd.name": "/unrelated/file", "proc.pid": 1})
        r = verify(m, ev + [bg, ev[0]], "falco")
        self.assertTrue(r["passed"])
        self.assertEqual(r["matched_pairs"], 3)
        self.assertEqual(r["relevant_alert_events"], 4)

    def test_old_alert_not_counted(self):
        m = self.manifest()
        ev = self.events(m, "falco")
        ev[0]["time"] = "2000-01-01T00:00:00Z"
        self.assertFalse(verify(m, ev, "falco")["passed"])

    def test_clean_unexpected_alert_fails(self):
        m = self.manifest("clean")
        ev = [{"timestamp": m["started_at"], "rule": {"id": "550"},
               "syscheck": {"path": m["directory"] + "/a.txt"}}]
        self.assertFalse(verify(m, ev, "wazuh")["passed"])
        self.assertTrue(verify(m, [], "wazuh")["passed"])

    def test_no_reuse(self):
        root = prepare(self.root / "one")
        with self.assertRaises(FileExistsError):
            prepare(root)
        run(root, "clean")
        with self.assertRaises(ValueError):
            run(root, "clean")

    def test_symlink_refused(self):
        root = prepare(self.root / "one")
        f = root / "files" / "a.txt"
        f.unlink()
        f.symlink_to(root / "release.txt")
        with self.assertRaises(ValueError):
            run(root, "write")

    def test_malformed_ndjson_fails(self):
        f = self.root / "bad.jsonl"
        f.write_text("{}\nnot-json\n")
        with self.assertRaises(ValueError):
            read_ndjson(f)


if __name__ == "__main__":
    unittest.main()
