"""CLI orchestrator for BEAR Inherited Supply Chain Risk POC."""

import argparse
import json
import os
import subprocess
from typing import Any, Dict, List

from .analyze import verify_reconciliations
from .depsdev_client import SourceMapper
from .models import CollectionStatus, ScorecardObservation
from .osv_client import OsvClient
from .report import export_outputs
from .sbom import parse_cyclonedx_sbom
from .scorecard_client import ScorecardClient


def _load_sample_manifest_yaml(path: str) -> List[Dict[str, Any]]:
    """Minimal stdlib parser for sample-manifest.yaml roots list."""
    roots: List[Dict[str, Any]] = []
    current: Dict[str, Any] = {}
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("- sample_id:"):
                if current:
                    roots.append(current)
                current = {"sample_id": line.split(":", 1)[1].strip().strip('"')}
            elif current and ":" in line and not line.startswith("manifests:"):
                k, v = line.split(":", 1)
                current[k.strip()] = v.strip().strip('"')
    if current:
        roots.append(current)
    return roots


def _prepare_live_sbom(root: Dict[str, Any], raw_dir: str, syft_image: str) -> str:
    sid = root["sample_id"]
    repo_dir = os.path.join(raw_dir, "repos", sid)
    sbom_dir = os.path.join(raw_dir, "sboms")
    os.makedirs(sbom_dir, exist_ok=True)
    sbom_path = os.path.join(sbom_dir, f"{sid}.cdx.json")

    if not os.path.exists(repo_dir):
        subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", root["pinned_ref"], root["repo_url"], repo_dir],
            check=True,
        )
    head_sha = subprocess.check_output(["git", "-C", repo_dir, "rev-parse", "HEAD"], text=True).strip()
    if head_sha != root["pinned_commit"]:
        raise RuntimeError(f"HEAD mismatch for {sid}: got {head_sha}, expected {root['pinned_commit']}")

    res = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{repo_dir}:/src:ro", syft_image, "/src", "-o", "cyclonedx-json"],
        capture_output=True,
        text=True,
        check=True,
    )
    with open(sbom_path, "w", encoding="utf-8") as f:
        f.write(res.stdout)
    return sbom_path


def run_pipeline(base_dir: str, mode: str) -> int:
    with open(os.path.join(base_dir, "pinned-sources.json"), "r", encoding="utf-8") as f:
        pinned = json.load(f)

    run_mode_label = "offline_fixture" if mode == "offline" else "live"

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
        docker_chk = subprocess.run(["docker", "info"], capture_output=True)
        if docker_chk.returncode != 0:
            raise RuntimeError("Docker daemon is not running; required for live Syft/GUAC execution.")
        roots_meta = _load_sample_manifest_yaml(os.path.join(base_dir, "sample-manifest.yaml"))
        sc_client = ScorecardClient(api_base=pinned["tools"]["scorecard"]["api_base"])
        osv_client = OsvClient(api_base=pinned["tools"]["osv"]["api_base"])
        mapper = SourceMapper(api_base=pinned["tools"]["deps_dev"]["api_base"])
        sbom_dir = os.path.join(base_dir, "out", "raw", "sboms")

    root_observations: Dict[str, ScorecardObservation] = {}
    all_records: List[Dict[str, Any]] = []
    reconciliations = []

    for root in roots_meta:
        sid = root["sample_id"]
        root_observations[sid] = sc_client.get_scorecard(root["repo_url"])
        if mode == "offline":
            sbom_path = os.path.join(sbom_dir, f"{sid}.cdx.json")
        else:
            sbom_path = _prepare_live_sbom(
                root, os.path.join(base_dir, "out", "raw"), pinned["tools"]["syft"]["image"]
            )

        recs, recon = parse_cyclonedx_sbom(
            sbom_path=sbom_path,
            sample_id=sid,
            root_ecosystem=root["ecosystem"],
            root_repo_url=root["repo_url"],
            root_commit=root["pinned_commit"],
        )

        for r in recs:
            r["run_mode"] = run_mode_label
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
        mode=run_mode_label,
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
