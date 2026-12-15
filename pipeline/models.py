"""Data models and explicit missingness states for the BEAR POC."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class CollectionStatus(str, Enum):
    OBSERVED = "observed"
    NO_PUBLIC_RECORD = "no_public_record"
    NO_VULN_CERTIFIED = "no_vuln_certified"
    NOT_SCANNED = "not_scanned"
    SOURCE_UNMAPPED = "source_unmapped"
    UNSUPPORTED_IDENTIFIER = "unsupported_identifier"
    INCOMPLETE_SBOM_GRAPH = "incomplete_sbom_graph"
    RATE_LIMITED = "rate_limited"
    QUERY_FAILED = "query_failed"
    AMBIGUOUS_MAPPING = "ambiguous_mapping"


@dataclass
class OsvAdvisoryMatch:
    id: str
    url: str
    affected_match: bool
    fixed_version: Optional[str]
    query_time: str
    source: str


@dataclass
class ScorecardObservation:
    repo_url: str
    commit_or_tag: Optional[str]
    aggregate: Optional[float]
    checks: Dict[str, Optional[float]] = field(default_factory=dict)
    scan_date: Optional[str] = None
    scanner_version: Optional[str] = None
    result_source: Optional[str] = None
    status: str = CollectionStatus.NO_PUBLIC_RECORD.value


@dataclass
class SbomReconciliation:
    sample_id: str
    input_components: int
    analyzed_components: int
    excluded_components: int
    exclusion_reasons: Dict[str, int] = field(default_factory=dict)
    edge_count: int = 0
    occurrence_count: int = 0
    unique_package_versions: int = 0
    mapped_sources: int = 0
    scorecard_covered: int = 0
    osv_affected_matches: int = 0
    osv_no_vuln_certified: int = 0
    unknown_records: int = 0

    def is_valid(self) -> bool:
        return self.input_components == (self.analyzed_components + self.excluded_components)
