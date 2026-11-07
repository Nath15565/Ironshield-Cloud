import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ironshield.evaluation import compare_reports, evaluate_manifest, fixture_bytes
from scripts.run_evaluation_suite import load_locked_manifests, verify_snapshot
from scripts.release_gate import build_gate_steps


class EvaluationSuiteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def evaluate(self, cases):
        manifest=self.root/"cases.json"
        manifest.write_text(json.dumps({"cases":cases}),encoding="utf-8")
        return evaluate_manifest(manifest)

    def case(self, identity="one", label="benign", **extra):
        return dict(id=identity,name="example.txt",text="Ordinary evaluation text.",label=label,split="development",provenance="Authored test",**extra)

    def report(self):
        return self.evaluate([self.case()])

    def test_repeat_fixture_is_bounded_and_deterministic(self):
        self.assertEqual(fixture_bytes({"text": "AB", "repeat": 3}), b"ABABAB")
        for count in (-1, 64 * 1024 * 1024 + 1, "3"):
            with self.subTest(count=count), self.assertRaises(ValueError):
                fixture_bytes({"text": "A", "repeat": count})

    def test_observations_do_not_become_security_ground_truth(self):
        report=self.evaluate([self.case(label="observation"),self.case("pattern",label="suspicious_pattern",expected_reasons=["embedded_script"])])
        metrics=report["metrics"]
        self.assertEqual(metrics["benign_count"],0)
        self.assertIsNone(metrics["benign_flag_rate"])
        self.assertIsNone(metrics["malicious_recall"])
        self.assertEqual(metrics["observation_count"],1)
        self.assertEqual(metrics["patterns_missed"],1)
        self.assertEqual(metrics["pattern_evidence_missed"],1)

    def test_profile_and_elapsed_time_are_recorded(self):
        report=self.evaluate([self.case(profile="default")])
        row=report["cases"][0]
        self.assertTrue(row["configuration"]["use_signature_check"])
        self.assertFalse(row["configuration"]["cache_enabled"])
        self.assertEqual(row["configuration"]["known_clean_hashes"],[])
        self.assertGreaterEqual(row["scan_ms"],0)
        self.assertEqual(len(row["configuration_sha256"]),64)

    def test_empty_selection_duplicate_ids_and_unknown_profiles_fail(self):
        for cases in ([],[self.case(),self.case()],[self.case(profile="allow-everything")]):
            with self.subTest(cases=cases),self.assertRaises(ValueError): self.evaluate(cases)

    def test_fixture_hash_mismatch_fails_before_scanning(self):
        with patch("ironshield.evaluation.MalwareRiskScanner.scan_bytes") as scan:
            with self.assertRaisesRegex(ValueError,"Fixture content changed"):
                self.evaluate([self.case(sha256="0"*64)])
            scan.assert_not_called()

    def test_missing_provenance_fails_before_scanning(self):
        case=self.case(); case.pop("provenance")
        with patch("ironshield.evaluation.MalwareRiskScanner.scan_bytes") as scan:
            with self.assertRaisesRegex(ValueError,"provenance"): self.evaluate([case])
            scan.assert_not_called()

    def test_external_hash_drift_and_link_inputs_fail(self):
        path=self.root/"input.txt"; path.write_bytes(b"hello")
        case=self.case(path=str(path),sha256="0"*64)
        with self.assertRaisesRegex(ValueError,"changed"): self.evaluate([case])
        case["sha256"]=hashlib.sha256(b"hello").hexdigest()
        with patch("pathlib.Path.is_symlink",return_value=True),self.assertRaisesRegex(ValueError,"Linked"):
            self.evaluate([case])

    def test_baseline_rejects_settings_membership_threshold_and_content_drift(self):
        baseline=self.report()
        mutations=[lambda r:r.update(threshold=30),lambda r:r.update(manifest_sha256="changed"),
                   lambda r:r["cases"].clear(),lambda r:r["cases"].append(copy.deepcopy(r["cases"][0])),
                   lambda r:r["cases"][0].update(configuration_sha256="changed"),
                   lambda r:r["cases"][0].update(sha256="changed"),
                   lambda r:r["cases"][0].update(origin_metadata_token="changed"),
                   lambda r:r["cases"][0].update(signature_status="HashMismatch")]
        for mutate in mutations:
            current=copy.deepcopy(baseline);mutate(current)
            with self.subTest(mutation=mutate),self.assertRaises(ValueError):compare_reports(current,baseline)

    def test_known_misses_remain_visible_without_permanent_gate_failure(self):
        baseline=self.evaluate([self.case(label="suspicious_pattern",expected_reasons=["embedded_script"])])
        self.assertEqual(baseline["metrics"]["patterns_missed"],1)
        self.assertEqual(compare_reports(copy.deepcopy(baseline),baseline),[])
        self.assertTrue(compare_reports(copy.deepcopy(baseline),baseline,strict_expectations=True))

    def test_new_false_alarm_and_lost_detection_are_regressions(self):
        baseline=self.report();current=copy.deepcopy(baseline);current["cases"][0]["flagged"]=True
        self.assertIn("New false alarm",compare_reports(current,baseline)[0])
        for report in (baseline,current):report["cases"][0]["label"]="suspicious_pattern"
        baseline["cases"][0]["flagged"]=True;current["cases"][0]["flagged"]=False
        self.assertIn("Lost detection",compare_reports(current,baseline)[0])

    def test_lost_expected_evidence_fails_even_if_score_stays_high(self):
        baseline=self.report();baseline["cases"][0]["flagged"]=True
        current=copy.deepcopy(baseline);current["cases"][0]["missing_expected_reasons"]=["living_off_land_chain"]
        self.assertIn("Missing expected evidence",compare_reports(current,baseline)[0])

    def test_disappearing_and_new_coverage_gaps_require_review(self):
        baseline=self.report();current=copy.deepcopy(baseline)
        current["cases"][0]["inspection_status"]="partial"
        self.assertIn("coverage changed",compare_reports(current,baseline)[0])
        self.assertIn("gap disappeared",compare_reports(baseline,current)[0])

    def test_errors_and_inspection_expectations_are_not_hidden(self):
        baseline=self.report();current=copy.deepcopy(baseline)
        current["cases"][0].update(error="read failed",inspection_expectation_missed=True)
        messages=compare_reports(current,baseline)
        self.assertEqual(len(messages),2)

    def test_snapshot_detects_changed_missing_and_added_files(self):
        file=self.root/"source.txt";file.write_bytes(b"snapshot")
        manifest={"files":[dict(path="source.txt",size=8,sha256=hashlib.sha256(b"snapshot").hexdigest())]}
        (self.root/"snapshot-manifest.json").write_text(json.dumps(manifest))
        self.assertEqual(verify_snapshot(self.root),1)
        file.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError,"changed"):verify_snapshot(self.root)
        file.write_bytes(b"snapshot");extra=self.root/"extra.txt";extra.write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError,"membership"):verify_snapshot(self.root)

    def test_suite_hash_lock_and_reserved_separation_are_enforced(self):
        locks={}
        for name in ("development","reserved"):
            case=self.case(identity=name,family=name);case["sha256"]=name
            path=self.root/(name+".json");path.write_text(json.dumps({"cases":[case]}))
            locks[name]=dict(file=path.name,cases=1,sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        lock=self.root/"suite-lock.json";lock.write_text(json.dumps({"manifests":locks}))
        self.assertEqual(len(load_locked_manifests(self.root)[1]),2)
        path=self.root/"reserved.json";payload=json.loads(path.read_text());payload["cases"][0]["family"]="development"
        path.write_text(json.dumps(payload))
        with self.assertRaisesRegex(ValueError,"manifest changed"):load_locked_manifests(self.root)
        locks["reserved"]["sha256"]=hashlib.sha256(path.read_bytes()).hexdigest();lock.write_text(json.dumps({"manifests":locks}))
        with self.assertRaisesRegex(ValueError,"leakage"):load_locked_manifests(self.root)

    def test_release_gate_runs_development_only(self):
        for path in (self.root/"validation/evaluation-v1/suite-lock.json",self.root/"baselines/evaluation-suite-v1/baseline-lock.json"):
            path.parent.mkdir(parents=True,exist_ok=True);path.write_text("{}")
        steps=build_gate_steps(self.root)
        step=next(step for step in steps if step.name=="evaluation_development")
        self.assertNotIn("--include-reserved",step.args)
        self.assertNotIn("--include-local",step.args)


if __name__=="__main__":unittest.main()
