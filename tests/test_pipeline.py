"""Deterministic offline unit and integration tests for the BEAR POC."""

import json
import os
import unittest
from unittest.mock import patch

from pipeline.analyze import (
    compute_check_gap_rates,
    compute_non_vuln_mean,
    compute_sensitivity_tables,
    compute_shared_exposure,
    verify_reconciliations,
)
from pipeline.cli import run_pipeline
from pipeline.models import CollectionStatus, SbomReconciliation, ScorecardObservation
from pipeline.osv_client import is_version_affected
from pipeline.sbom import normalize_purl, parse_cyclonedx_sbom

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class TestBearPipeline(unittest.TestCase):
    def test_purl_normalization_preserves_version_and_qualifiers(self):
        purl, eco, ver = normalize_purl("pkg:npm/%40scope/pkg@1.2.3?vcs_url=git")
        self.assertEqual(purl, "pkg:npm/@scope/pkg@1.2.3?vcs_url=git")
        self.assertEqual(eco, "npm")
        self.assertEqual(ver, "1.2.3")

    def test_cyclonedx_graph_and_reconciliation(self):
        sbom_path = os.path.join(BASE_DIR, "testdata", "sboms", "npm-express.cdx.json")
        recs, recon = parse_cyclonedx_sbom(
            sbom_path, "npm-express", "npm", "https://github.com/expressjs/express", "abc"
        )
        self.assertTrue(recon.is_valid())
        self.assertEqual(recon.input_components, 3)
        self.assertEqual(recon.analyzed_components, 2)
        self.assertEqual(recon.excluded_components, 1)
        self.assertEqual(recon.exclusion_reasons.get("missing_purl"), 1)
        depths = {r["name"]: r["depth"] for r in recs}
        self.assertEqual(depths["send"], 1)
        self.assertEqual(depths["debug"], 2)

    def test_osv_exact_version_matching(self):
        vuln = {
            "id": "GHSA-test",
            "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.19.1"}]}]}],
        }
        aff, fixed = is_version_affected("0.19.0", vuln)
        self.assertTrue(aff)
        self.assertEqual(fixed, "0.19.1")
        aff2, _ = is_version_affected("0.19.1", vuln)
        self.assertFalse(aff2)

    def test_check_gap_rates_and_non_vuln_mean(self):
        obs = {
            "r1": ScorecardObservation("u1", "c1", 8.0, {"Maintained": 10.0, "Branch-Protection": None, "Vulnerabilities": 10.0}, status=CollectionStatus.OBSERVED.value),
            "r2": ScorecardObservation("u2", "c2", 7.0, {"Maintained": 3.0, "Branch-Protection": 8.0, "Vulnerabilities": 8.0}, status=CollectionStatus.OBSERVED.value),
        }
        gaps = compute_check_gap_rates(obs, fail_threshold=5.0)
        self.assertEqual(gaps["Maintained"]["failing"], 1)
        self.assertEqual(gaps["Maintained"]["usable"], 2)
        self.assertEqual(gaps["Branch-Protection"]["missing"], 1)
        self.assertEqual(gaps["Branch-Protection"]["usable"], 1)
        self.assertEqual(compute_non_vuln_mean(obs["r1"].checks), 10.0)

    def test_shared_exposure_and_sensitivity(self):
        records = [
            {"sample_id": "r1", "dependency_purl": "pkg:npm/debug@4.3.7", "source_repo_url": "https://github.com/debug-js/debug", "scorecard_aggregate": 5.5, "osv_advisories": []},
            {"sample_id": "r2", "dependency_purl": "pkg:npm/debug@4.3.7", "source_repo_url": "https://github.com/debug-js/debug", "scorecard_aggregate": 5.5, "osv_advisories": [{"id": "V1"}]},
        ]
        shared = compute_shared_exposure(records)
        self.assertEqual(shared["shared_purls"][0]["distinct_roots"], 2)
        self.assertEqual(shared["shared_repos"][0]["distinct_roots"], 2)

        obs = {"r1": ScorecardObservation("u1", "c1", 8.5, status=CollectionStatus.OBSERVED.value)}
        sens = compute_sensitivity_tables(obs, records)
        self.assertEqual(sens["high_score_root_sensitivity"][0]["included_roots"], 1)

    def test_end_to_end_offline_pipeline(self):
        with patch("urllib.request.urlopen", side_effect=AssertionError("Network call in offline mode")):
            rc = run_pipeline(BASE_DIR, "offline")
        self.assertEqual(rc, 0)
        report_path = os.path.join(BASE_DIR, "reports", "report.md")
        self.assertTrue(os.path.exists(report_path))
        with open(report_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("exploratory sample", content.lower())
        self.assertIn("not** claim statistical significance", content.lower())

        # Validate every JSONL row against schema required fields
        with open(os.path.join(BASE_DIR, "schemas", "normalized-record.v1.json"), "r", encoding="utf-8") as f:
            schema = json.load(f)
        required = set(schema["required"])
        jsonl_path = os.path.join(BASE_DIR, "out", "normalized", "records.jsonl")
        with open(jsonl_path, "r", encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        self.assertGreater(len(rows), 0)
        for row in rows:
            self.assertTrue(required.issubset(row.keys()))

    def test_reconciliation_mismatch_raises(self):
        bad = SbomReconciliation("bad-root", input_components=5, analyzed_components=2, excluded_components=1)
        with self.assertRaises(ValueError):
            verify_reconciliations([bad])


if __name__ == "__main__":
    unittest.main()
