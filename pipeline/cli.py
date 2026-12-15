"""CLI orchestrator for BEAR Inherited Supply Chain Risk POC."""

import argparse
import json
import os
from typing import Any, Dict, List

from .analyze import verify_reconciliations
from .depsdev_client import SourceMapper
from .models import CollectionStatus, ScorecardObservation
from .osv_client import OsvClient
from .report import export_outputs
from .sbom import parse_cyclonedx_sbom
from .scorecard_client import ScorecardClient


def run_pipeline(base_dir: str, mode: str) -> int:
    with open(os.path.join(base_dir, "pinned-sources.json"), "r", encoding="utf-8") as f:
        pinned = json.load(f)

    if mode == "offline":
        testdata_dir = os.path.join(base_dir, "testdata")
        with open(os.path.join(testdata_dir, "manifest.json"), "r", encoding="utf-8") as f:
            roots_meta = json.load(f)["roots"]
        with open(os.path.join(testdata_dir, "scorecard.json"), "r", encoding="utf-8") as f:
            sc_fixtures = json.load(f)
        with open(os.path.join(testdata_dir, "osv.json"), "r", encoding="utf-8") as f:
            osv_fixtures = json.load(f)
        with open(os.path.join(testdata_dir, "source_mapping.json"), "r", encoding="utf-8") as f:
            map_fixtures = json.load(f)

        sc_client = ScorecardClient(fixtures=sc_fixtures)
        osv_client = OsvClient(fixtures=osv_fixtures)
        mapper = SourceMapper(fixtures=map_fixtures)
        sbom_dir = os.path.join(testdata_dir, "sboms")
    else:
        raise NotImplementedError("Use scripts/run-live.ps1 or --mode offline for deterministic fixtures.")

    root_observations: Dict[str, ScorecardObservation] = {}
    all_records: List[Dict[str, Any]] = []
    reconciliations = []

    for root in roots_meta:
        sid = root["sample_id"]
        root_observations[sid] = sc_client.get_scorecard(root["repo_url"])
        sbom_path = os.path.join(sbom_dir, f"{sid}.cdx.json")
        recs, recon = parse_cyclonedx_sbom(
            sbom_path=sbom_path,
            sample_id=sid,
            root_ecosystem=root["ecosystem"],
            root_repo_url=root["repo_url"],
            root_commit=root["pinned_commit"],
        )

        for r in recs:
            src_url, map_method, map_status = mapper.map_purl(
                r["dependency_purl"], r["name"], r["version"]
            )
            r["source_repo_url"] = src_url
            r["source_commit_or_tag"] = None
            r["mapping_method"] = map_method
            r["mapping_status"] = map_status
            r["collection_status"]["source_mapping"] = map_status
            if map_status == CollectionStatus.OBSERVED.value:
                recon.mapped_sources += 1

            sc_obs = sc_client.get_scorecard(src_url)
            r["scorecard_aggregate"] = sc_obs.aggregate
            r["scorecard_checks"] = sc_obs.checks
            r["scorecard_scan_date"] = sc_obs.scan_date
            r["scorecard_version"] = sc_obs.scanner_version
            r["scorecard_source"] = sc_obs.result_source
            r["collection_status"]["scorecard"] = sc_obs.status
            if sc_obs.status == CollectionStatus.OBSERVED.value:
                recon.scorecard_covered += 1

            advisories, osv_status = osv_client.query_purl(r["dependency_purl"], r["version"])
            r["osv_advisories"] = advisories
            r["osv_status"] = osv_status
            r["collection_status"]["osv"] = osv_status
            if advisories:
                recon.osv_affected_matches += 1
            elif osv_status == CollectionStatus.NO_VULN_CERTIFIED.value:
                recon.osv_no_vuln_certified += 1

        reconciliations.append(recon)
        all_records.extend(recs)

    verify_reconciliations(reconciliations)
    export_outputs(
        out_dir=os.path.join(base_dir, "out"),
        reports_dir=os.path.join(base_dir, "reports"),
        mode=mode,
        roots_meta=roots_meta,
        root_observations=root_observations,
        records=all_records,
        reconciliations=reconciliations,
        pinned_sources=pinned,
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="BEAR Inherited Supply Chain Risk POC")
    parser.add_argument("--mode", choices=["offline", "live"], default="offline")
    parser.add_argument("--base-dir", default=".")
    args = parser.parse_args()
    return run_pipeline(os.path.abspath(args.base_dir), args.mode)


if __name__ == "__main__":
    raise SystemExit(main())
