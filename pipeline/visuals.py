"""Generate accessible SVG visual evidence from normalized BEAR POC data."""

import os
from typing import Any, Dict, List

from .models import CollectionStatus, ScorecardObservation


def generate_visuals(
    evidence_dir: str,
    root_observations: Dict[str, ScorecardObservation],
    records: List[Dict[str, Any]],
) -> None:
    os.makedirs(evidence_dir, exist_ok=True)
    _write_before_after_svg(os.path.join(evidence_dir, "before_after_view.svg"), root_observations, records)
    _write_coverage_svg(os.path.join(evidence_dir, "coverage_missingness.svg"), records)


def _write_before_after_svg(
    path: str,
    root_observations: Dict[str, ScorecardObservation],
    records: List[Dict[str, Any]],
) -> None:
    sample_id = "npm-express"
    root_obs = root_observations.get(sample_id)
    root_score = root_obs.aggregate if root_obs and root_obs.aggregate is not None else "N/A"
    deps = [r for r in records if r["sample_id"] == sample_id]
    osv_count = sum(len(r.get("osv_advisories", [])) for r in deps)
    low_deps = sum(1 for r in deps if r.get("scorecard_aggregate") is not None and r["scorecard_aggregate"] < 5.0)

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="680" height="220" role="img" aria-label="Before and after view for npm-express">
  <rect width="680" height="220" fill="#0f172a" rx="8"/>
  <text x="24" y="34" fill="#f8fafc" font-family="sans-serif" font-size="16" font-weight="bold">Before vs. After: Root-Only vs. Dependency Tree ({sample_id})</text>
  <rect x="24" y="56" width="290" height="110" fill="#1e293b" stroke="#38bdf8" rx="6"/>
  <text x="40" y="84" fill="#38bdf8" font-family="sans-serif" font-size="14" font-weight="bold">Root-Only Scorecard View</text>
  <text x="40" y="112" fill="#e2e8f0" font-family="sans-serif" font-size="13">Aggregate Score: {root_score} / 10</text>
  <text x="40" y="136" fill="#94a3b8" font-family="sans-serif" font-size="12">Hides transitive dependencies</text>
  <rect x="360" y="56" width="296" height="110" fill="#1e293b" stroke="#f59e0b" rx="6"/>
  <text x="376" y="84" fill="#f59e0b" font-family="sans-serif" font-size="14" font-weight="bold">Whole Dependency-Tree View</text>
  <text x="376" y="112" fill="#e2e8f0" font-family="sans-serif" font-size="13">Observed Nodes: {len(deps)} | OSV Matches: {osv_count}</text>
  <text x="376" y="136" fill="#94a3b8" font-family="sans-serif" font-size="12">Low-Score Deps (&lt;5.0): {low_deps}</text>
  <text x="24" y="196" fill="#94a3b8" font-family="sans-serif" font-size="11">Generated visualization from offline fixture run (n=1 root, {len(deps)} unique package-versions).</text>
</svg>
"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(svg)


def _write_coverage_svg(path: str, records: List[Dict[str, Any]]) -> None:
    total = len(records) or 1
    mapped = sum(1 for r in records if r["collection_status"]["source_mapping"] == CollectionStatus.OBSERVED.value)
    sc_cov = sum(1 for r in records if r["collection_status"]["scorecard"] == CollectionStatus.OBSERVED.value)
    osv_cov = sum(
        1
        for r in records
        if r["collection_status"]["osv"] in (CollectionStatus.OBSERVED.value, CollectionStatus.NO_VULN_CERTIFIED.value)
    )

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="680" height="200" role="img" aria-label="Coverage and missingness panel">
  <rect width="680" height="200" fill="#0f172a" rx="8"/>
  <text x="24" y="34" fill="#f8fafc" font-family="sans-serif" font-size="16" font-weight="bold">Coverage &amp; Missingness Panel (n={len(records)} unique package-versions)</text>
  <text x="24" y="72" fill="#e2e8f0" font-family="sans-serif" font-size="13">Source Mapping Observed: {mapped}/{total}</text>
  <rect x="260" y="58" width="{int(380 * mapped / total)}" height="18" fill="#38bdf8" rx="3"/>
  <text x="24" y="108" fill="#e2e8f0" font-family="sans-serif" font-size="13">Scorecard Observed: {sc_cov}/{total}</text>
  <rect x="260" y="94" width="{int(380 * sc_cov / total)}" height="18" fill="#10b981" rx="3"/>
  <text x="24" y="144" fill="#e2e8f0" font-family="sans-serif" font-size="13">OSV Queried/Certified: {osv_cov}/{total}</text>
  <rect x="260" y="130" width="{int(380 * osv_cov / total)}" height="18" fill="#a855f7" rx="3"/>
  <text x="24" y="180" fill="#94a3b8" font-family="sans-serif" font-size="11">Generated visualization; missingness is preserved explicitly and never treated as zero or safe.</text>
</svg>
"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(svg)
