"""CycloneDX SBOM parser, PURL normalizer, and graph/reconciliation builder."""

import hashlib
import json
from collections import deque
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from .models import CollectionStatus, SbomReconciliation

SUPPORTED_ECOSYSTEMS = {"npm", "pypi", "golang"}


def normalize_purl(raw_purl: Optional[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Normalize a PURL while preserving version and qualifiers.

    Returns (normalized_purl, ecosystem, version).
    """
    if not raw_purl or not raw_purl.startswith("pkg:"):
        return None, None, None

    # Split qualifiers/subpath
    base_part = raw_purl
    qualifiers = ""
    if "?" in base_part:
        base_part, q_part = base_part.split("?", 1)
        qualifiers = "?" + q_part

    # Extract ecosystem
    after_pkg = base_part[4:]
    if "/" not in after_pkg:
        return None, None, None
    eco, rest = after_pkg.split("/", 1)
    eco = eco.lower()

    # Extract version
    version = None
    if "@" in rest:
        name_part, version = rest.rsplit("@", 1)
        version = unquote(version)
    else:
        name_part = rest

    # Normalize Go/PyPI/npm casing where appropriate without dropping scope
    if eco == "pypi":
        name_part = name_part.lower().replace("_", "-")
    elif eco == "npm":
        name_part = unquote(name_part)

    rebuilt = f"pkg:{eco}/{name_part}"
    if version:
        rebuilt += f"@{version}"
    rebuilt += qualifiers
    return rebuilt, eco, version


def parse_cyclonedx_sbom(
    sbom_path: str,
    sample_id: str,
    root_ecosystem: str,
    root_repo_url: str,
    root_commit: str,
) -> Tuple[List[Dict[str, Any]], SbomReconciliation]:
    """Parse a CycloneDX JSON SBOM into normalized dependency records and reconciliation."""
    with open(sbom_path, "rb") as f:
        raw_bytes = f.read()
    sbom_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    data = json.loads(raw_bytes.decode("utf-8"))

    metadata = data.get("metadata", {})
    generated_at = metadata.get("timestamp", "")
    syft_version = "unknown"
    tools = metadata.get("tools", {})
    if isinstance(tools, dict):
        comps = tools.get("components", [])
        if comps:
            syft_version = comps[0].get("version", "unknown")
    elif isinstance(tools, list) and tools:
        syft_version = tools[0].get("version", "unknown")

    root_comp = metadata.get("component", {})
    root_ref = root_comp.get("bom-ref") or root_comp.get("purl") or root_comp.get("name", "root")
    root_purl, _, _ = normalize_purl(root_comp.get("purl"))

    # Build adjacency list from dependencies
    adj: Dict[str, List[str]] = {}
    edge_count = 0
    for dep in data.get("dependencies", []):
        ref = dep.get("ref")
        depends_on = dep.get("dependsOn", []) or []
        if ref:
            adj[ref] = depends_on
            edge_count += len(depends_on)

    # BFS from root_ref to compute depth and shortest path
    depth_map: Dict[str, int] = {}
    path_map: Dict[str, List[str]] = {}
    if root_ref in adj:
        q = deque([(root_ref, 0, [root_ref])])
        visited = {root_ref}
        while q:
            curr, d, p = q.popleft()
            depth_map[curr] = d
            path_map[curr] = p
            for nxt in adj.get(curr, []):
                if nxt not in visited:
                    visited.add(nxt)
                    q.append((nxt, d + 1, p + [nxt]))

    components = data.get("components", []) or []
    input_components = len(components)
    exclusion_reasons: Dict[str, int] = {}
    analyzed_by_purl: Dict[str, Dict[str, Any]] = {}
    analyzed_count = 0
    excluded_count = 0

    for comp in components:
        raw_purl = comp.get("purl")
        if not raw_purl:
            excluded_count += 1
            exclusion_reasons["missing_purl"] = exclusion_reasons.get("missing_purl", 0) + 1
            continue

        norm_purl, eco, version = normalize_purl(raw_purl)
        if not eco or eco not in SUPPORTED_ECOSYSTEMS:
            excluded_count += 1
            exclusion_reasons["unsupported_ecosystem"] = (
                exclusion_reasons.get("unsupported_ecosystem", 0) + 1
            )
            continue

        if not version:
            excluded_count += 1
            exclusion_reasons["missing_version"] = exclusion_reasons.get("missing_version", 0) + 1
            continue

        analyzed_count += 1
        bom_ref = comp.get("bom-ref", norm_purl)
        depth = depth_map.get(bom_ref)
        path = path_map.get(bom_ref, [])
        rel_status = (
            CollectionStatus.OBSERVED.value
            if depth is not None
            else CollectionStatus.INCOMPLETE_SBOM_GRAPH.value
        )

        if norm_purl in analyzed_by_purl:
            analyzed_by_purl[norm_purl]["occurrence_count"] += 1
        else:
            analyzed_by_purl[norm_purl] = {
                "schema_version": "1.0.0",
                "sample_id": sample_id,
                "ecosystem": root_ecosystem,
                "root_repo_url": root_repo_url,
                "root_commit": root_commit,
                "root_package_purl": root_purl,
                "sbom_format": "cyclonedx-json",
                "sbom_sha256": sbom_sha256,
                "syft_version": syft_version,
                "generated_at": generated_at,
                "dependency_purl": norm_purl,
                "name": comp.get("name", ""),
                "version": version,
                "depth": depth,
                "relationship_source": "cyclonedx_dependencies" if depth is not None else "component_only",
                "occurrence_count": 1,
                "root_to_dependency_path": path,
                "collection_status": {
                    "sbom": rel_status,
                    "source_mapping": CollectionStatus.NOT_SCANNED.value,
                    "scorecard": CollectionStatus.NOT_SCANNED.value,
                    "osv": CollectionStatus.NOT_SCANNED.value,
                },
            }

    records = list(analyzed_by_purl.values())
    reconciliation = SbomReconciliation(
        sample_id=sample_id,
        input_components=input_components,
        analyzed_components=analyzed_count,
        excluded_components=excluded_count,
        exclusion_reasons=exclusion_reasons,
        edge_count=edge_count,
        occurrence_count=analyzed_count,
        unique_package_versions=len(records),
    )
    return records, reconciliation
