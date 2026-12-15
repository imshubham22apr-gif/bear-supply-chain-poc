# Data Dictionary (`schemas/normalized-record.v1.json`)

| Field | Type | Description |
|---|---|---|
| `schema_version` | string | Fixed `"1.0.0"` |
| `sample_id` | string | Root identifier (e.g., `npm-express`) |
| `ecosystem` | string | `npm`, `pypi`, or `go` |
| `root_repo_url` | string | Public GitHub URL of the root |
| `root_commit` | string | Pinned commit SHA |
| `sbom_sha256` | string | SHA-256 of the input CycloneDX JSON |
| `dependency_purl` | string | Normalized PURL preserving version and qualifiers |
| `depth` | int/null | BFS shortest-path depth from root (`null` if graph edge missing) |
| `occurrence_count` | int | Component occurrences within this root's SBOM |
| `source_repo_url` | string/null | Mapped GitHub source repository URL |
| `mapping_status` | string | Explicit mapping status |
| `scorecard_aggregate` | number/null | Raw Scorecard aggregate (`null` if unavailable) |
| `osv_advisories` | array | Exact-version-matched OSV advisories |
| `collection_status` | object | Per-source status (`sbom`, `source_mapping`, `scorecard`, `osv`) |

## Explicit Missingness States
- `observed`: Data returned and parsed.
- `no_public_record`: API returned no record for this identifier.
- `no_vuln_certified`: Explicit `NoVuln` certification.
- `not_scanned`: Intentionally skipped.
- `source_unmapped`: PURL could not be mapped to a GitHub repo.
- `ambiguous_mapping`: Multiple candidate source repos found.
- `unsupported_identifier`: Ecosystem/PURL not supported.
- `incomplete_sbom_graph`: SBOM lacked dependency edges for this node.
- `rate_limited`: HTTP 429 encountered.
- `query_failed`: Network or tool failure.
