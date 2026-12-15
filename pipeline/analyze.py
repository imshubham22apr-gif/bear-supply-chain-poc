"""Analysis and metric computation with explicit denominators and sensitivity tables."""

from collections import defaultdict
from typing import Any, Dict, List, Optional

from .models import CollectionStatus, SbomReconciliation, ScorecardObservation


def compute_non_vuln_mean(checks: Dict[str, Optional[float]]) -> Optional[float]:
    """Descriptive non-vulnerability check mean (excludes 'Vulnerabilities' and missing checks)."""
    vals = [
        v
        for k, v in checks.items()
        if k != "Vulnerabilities" and v is not None
    ]
    if not vals:
        return None
    return round(sum(vals) / len(vals), 2)


def compute_check_gap_rates(
    root_observations: Dict[str, ScorecardObservation],
    fail_threshold: float = 5.0,
) -> Dict[str, Dict[str, Any]]:
    """Compute check-level failing counts, usable denominators, and missing counts."""
    all_checks = set()
    for obs in root_observations.values():
        all_checks.update(obs.checks.keys())

    results: Dict[str, Dict[str, Any]] = {}
    total_roots = len(root_observations)
    for chk in sorted(all_checks):
        failing = 0
        usable = 0
        missing = 0
        for obs in root_observations.values():
            val = obs.checks.get(chk)
            if val is None or obs.status != CollectionStatus.OBSERVED.value:
                missing += 1
            else:
                usable += 1
                if val < fail_threshold:
                    failing += 1
        results[chk] = {
            "failing": failing,
            "usable": usable,
            "missing": missing,
            "total_roots": total_roots,
            "rate": round(failing / usable, 3) if usable > 0 else None,
        }
    return results


def compute_sensitivity_tables(
    root_observations: Dict[str, ScorecardObservation],
    records: List[Dict[str, Any]],
    high_cutoffs: List[float] = (7.0, 8.0, 9.0),
    low_cutoffs: List[float] = (4.0, 5.0, 6.0),
) -> Dict[str, Any]:
    """Compute exploratory high-score root vs. OSV/low-score dependency sensitivity."""
    by_root: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        by_root[r["sample_id"]].append(r)

    high_table = []
    for h_cut in high_cutoffs:
        included_roots = [
            sid
            for sid, obs in root_observations.items()
            if obs.aggregate is not None and obs.aggregate >= h_cut
        ]
        roots_with_osv = 0
        low_dep_counts = {str(l_cut): 0 for l_cut in low_cutoffs}
        unknown_dep_roots = 0

        for sid in included_roots:
            deps = by_root.get(sid, [])
            if any(d.get("osv_advisories") for d in deps):
                roots_with_osv += 1
            if any(d.get("scorecard_aggregate") is None for d in deps):
                unknown_dep_roots += 1
            for l_cut in low_cutoffs:
                if any(
                    d.get("scorecard_aggregate") is not None
                    and d["scorecard_aggregate"] < l_cut
                    for d in deps
                ):
                    low_dep_counts[str(l_cut)] += 1

        high_table.append({
            "high_root_cutoff": h_cut,
            "included_roots": len(included_roots),
            "roots_with_osv_match": roots_with_osv,
            "roots_with_low_dep_by_cutoff": low_dep_counts,
            "roots_with_unknown_dep_score": unknown_dep_roots,
        })
    return {"high_score_root_sensitivity": high_table}


def compute_shared_exposure(records: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Count distinct root projects reaching each exact package-version PURL and source repo."""
    purl_roots: Dict[str, set] = defaultdict(set)
    repo_roots: Dict[str, set] = defaultdict(set)

    for r in records:
        purl_roots[r["dependency_purl"]].add(r["sample_id"])
        if r.get("source_repo_url"):
            repo_roots[r["source_repo_url"]].add(r["sample_id"])

    shared_purls = [
        {"dependency_purl": p, "distinct_roots": len(s), "roots": sorted(s)}
        for p, s in purl_roots.items()
        if len(s) > 1
    ]
    shared_repos = [
        {"source_repo_url": repo, "distinct_roots": len(s), "roots": sorted(s)}
        for repo, s in repo_roots.items()
        if len(s) > 1
    ]
    shared_purls.sort(key=lambda x: (-x["distinct_roots"], x["dependency_purl"]))
    shared_repos.sort(key=lambda x: (-x["distinct_roots"], x["source_repo_url"]))
    return {"shared_purls": shared_purls, "shared_repos": shared_repos}


def verify_reconciliations(reconciliations: List[SbomReconciliation]) -> None:
    """Fail if any root's input components != analyzed + excluded."""
    for rec in reconciliations:
        if not rec.is_valid():
            raise ValueError(
                f"Reconciliation failed for {rec.sample_id}: "
                f"input={rec.input_components} != analyzed={rec.analyzed_components} + excluded={rec.excluded_components}"
            )
