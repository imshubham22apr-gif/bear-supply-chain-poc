"""Report, JSONL/CSV export, and visual evidence generator."""

import csv
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List

from .analyze import (
    compute_check_gap_rates,
    compute_non_vuln_mean,
    compute_sensitivity_tables,
    compute_shared_exposure,
)
from .models import SbomReconciliation, ScorecardObservation
from .visuals import generate_visuals


def export_outputs(
    out_dir: str,
    reports_dir: str,
    mode: str,
    roots_meta: List[Dict[str, Any]],
    root_observations: Dict[str, ScorecardObservation],
    records: List[Dict[str, Any]],
    reconciliations: List[SbomReconciliation],
    pinned_sources: Dict[str, Any],
) -> None:
    norm_dir = os.path.join(out_dir, "normalized")
    os.makedirs(norm_dir, exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)

    # 1. JSONL normalized dataset
    jsonl_path = os.path.join(norm_dir, "records.jsonl")
    with open(jsonl_path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")

    # 2. CSV summary table
    csv_path = os.path.join(norm_dir, "summary.csv")
    fieldnames = [
        "sample_id", "ecosystem", "dependency_purl", "version", "depth",
        "occurrence_count", "source_repo_url", "mapping_status",
        "scorecard_aggregate", "scorecard_status", "osv_match_count", "osv_status",
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow({
                "sample_id": r["sample_id"],
                "ecosystem": r["ecosystem"],
                "dependency_purl": r["dependency_purl"],
                "version": r["version"],
                "depth": r.get("depth"),
                "occurrence_count": r["occurrence_count"],
                "source_repo_url": r.get("source_repo_url"),
                "mapping_status": r.get("mapping_status"),
                "scorecard_aggregate": r.get("scorecard_aggregate"),
                "scorecard_status": r["collection_status"]["scorecard"],
                "osv_match_count": len(r.get("osv_advisories", [])),
                "osv_status": r.get("osv_status"),
            })

    gap_rates = compute_check_gap_rates(root_observations)
    sensitivity = compute_sensitivity_tables(root_observations, records)
    shared = compute_shared_exposure(records)

    # 3. Markdown report
    run_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report_path = os.path.join(reports_dir, "report.md")
    lines = [
        f"# BEAR Inherited Supply Chain Risk POC — Exploratory Report ({mode} mode)",
        "",
        f"**Run Timestamp (UTC):** `{run_ts}` | **Mode:** `{mode}` | **Roots:** `{len(roots_meta)}`",
        "",
        "> **Scope Notice:** In this exploratory sample, results reflect pipeline feasibility on a small, non-random set of repositories. They do **not** claim statistical significance, ecosystem prevalence, or causation.",
        "",
        "## 1. Sample Selection & Exclusions",
        "| Sample ID | Ecosystem | Repo | Pinned Ref | Status |",
        "|---|---|---|---|---|",
    ]
    for m in roots_meta:
        lines.append(
            f"| {m['sample_id']} | {m['ecosystem']} | {m['repo_url']} | `{m['pinned_ref']}` | {m.get('status', 'included')} |"
        )

    lines.extend([
        "",
        "## 2. Root Scorecard Overview",
        "| Sample ID | Aggregate | Non-Vuln Mean (Descriptive) | Status | Scan Date |",
        "|---|---|---|---|---|",
    ])
    for sid, obs in root_observations.items():
        nv_mean = compute_non_vuln_mean(obs.checks)
        lines.append(
            f"| {sid} | {obs.aggregate} | {nv_mean} | {obs.status} | {obs.scan_date} |"
        )

    lines.extend([
        "",
        "## 3. Scorecard Check Gap Rates (Threshold < 5.0)",
        "| Check | Failing | Usable | Missing | Gap Rate |",
        "|---|---|---|---|---|",
    ])
    for chk, info in gap_rates.items():
        lines.append(
            f"| {chk} | {info['failing']} | {info['usable']} | {info['missing']} | {info['rate']} |"
        )

    lines.extend([
        "",
        "## 4. SBOM Completeness & Reconciliation",
        "| Sample ID | Input | Analyzed | Excluded | Edges | Unique PURLs | Valid |",
        "|---|---|---|---|---|---|---|",
    ])
    for rec in reconciliations:
        lines.append(
            f"| {rec.sample_id} | {rec.input_components} | {rec.analyzed_components} | "
            f"{rec.excluded_components} | {rec.edge_count} | {rec.unique_package_versions} | {rec.is_valid()} |"
        )

    lines.extend([
        "",
        "## 5. High-Score Root Sensitivity (Exploratory)",
        "| High Root Cutoff | Included Roots | Roots w/ OSV Match | Low Dep (<4.0) | Low Dep (<5.0) | Low Dep (<6.0) | Unknown Dep Score |",
        "|---|---|---|---|---|---|---|",
    ])
    for row in sensitivity["high_score_root_sensitivity"]:
        ld = row["roots_with_low_dep_by_cutoff"]
        lines.append(
            f"| >= {row['high_root_cutoff']} | {row['included_roots']} | {row['roots_with_osv_match']} | "
            f"{ld['4.0']} | {ld['5.0']} | {ld['6.0']} | {row['roots_with_unknown_dep_score']} |"
        )

    lines.extend([
        "",
        "## 6. Shared Exposure (Distinct Roots)",
        f"- Shared exact package-version PURLs (>1 root): **{len(shared['shared_purls'])}**",
        f"- Shared mapped source repositories (>1 root): **{len(shared['shared_repos'])}**",
        "",
        "## 7. Limitations & Open Mentor Decisions",
        "- Sample size is 2 roots per ecosystem (6 total); not representative.",
        "- Thresholds (7/8/9 for roots, 4/5/6 for dependencies) are exploratory.",
        "- Missing Scorecard/source/OSV records are preserved explicitly and never treated as zero or safe.",
    ])

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    evidence_dir = os.path.join(os.path.dirname(reports_dir), "docs", "evidence")
    generate_visuals(evidence_dir, root_observations, records)
