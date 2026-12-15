# BEAR Inherited Supply Chain Risk POC

An exploratory, reproducible proof-of-concept for the OpenSSF BEAR Winter 2027 mentorship project: *"Measuring Inherited Supply Chain Risk Across Open Source Ecosystems."*

## Table of Contents
1. [Project Summary](#1-project-summary)
2. [Why Root-Project Score Alone Misses Dependency Context](#2-why-root-project-score-alone-misses-dependency-context)
3. [What This POC Does and Does Not Do](#3-what-this-poc-does-and-does-not-do)
4. [Quick Start: Offline Deterministic Mode](#4-quick-start-offline-deterministic-mode)
5. [Quick Start: Live Mode](#5-quick-start-live-mode)
6. [Architecture](#6-architecture)
7. [Repository Map](#7-repository-map)
8. [Sample Design](#8-sample-design)
9. [Tool-by-Tool Explanation](#9-tool-by-tool-explanation)
10. [Data Model and Statuses](#10-data-model-and-statuses)
11. [Metrics and Formulas](#11-metrics-and-formulas)
12. [Threshold Caveats](#12-threshold-caveats)
13. [Results from the Latest Verified Run](#13-results-from-the-latest-verified-run)
14. [Reading the Report and Charts](#14-reading-the-report-and-charts)
15. [Reproduce or Update the Sample](#15-reproduce-or-update-the-sample)
16. [Testing](#16-testing)
17. [Troubleshooting](#17-troubleshooting)
18. [Data Handling and Responsible Disclosure](#18-data-handling-and-responsible-disclosure)
19. [Limitations and Mentor Decisions](#19-limitations-and-mentor-decisions)
20. [References](#20-references)

---

## 1. Project Summary
This POC tests whether a reproducible pipeline can trace inherited supply chain risk from a pinned public repository through its [Syft](https://github.com/anchore/syft) SBOM, [GUAC](https://github.com/guacsec/guac) graph/source mapping, [OpenSSF Scorecard](https://github.com/ossf/scorecard) checks, and [OSV](https://osv.dev/) advisories.

## 2. Why Root-Project Score Alone Misses Dependency Context
A root repository may have a high Scorecard aggregate (e.g., `8.4/10` in our offline fixture for `npm-express`) while depending on a transitive package version with a public OSV advisory or a lower-scoring upstream repository. Evaluating only the root repository hides this inherited exposure.

## 3. What This POC Does and Does Not Do
- **Does:** Parse CycloneDX SBOMs, preserve dependency graph depth, normalize PURLs, match exact OSV versions, track explicit missingness, and reconcile all component counts.
- **Does Not:** Claim statistical representativeness across npm, PyPI, or Go; fuzz or discover new vulnerabilities; or rank/shame maintainers.

## 4. Quick Start: Offline Deterministic Mode
Prerequisites: Python 3.11+ (no network, no Docker, no tokens).
```powershell
cd c:\Users\dhara\Documents\Aashish\bear-supply-chain-poc
.\scripts\run-offline.ps1
```
- **Expected exit code:** `0`
- **Generated files:** [out/normalized/records.jsonl](out/normalized/records.jsonl), [out/normalized/summary.csv](out/normalized/summary.csv), [reports/report.md](reports/report.md), and `docs/evidence/*.svg`.

## 5. Quick Start: Live Mode
Prerequisites: Docker Desktop running (`anchore/syft:v1.18.1`, `ghcr.io/guacsec/guac:v0.10.0`) and outbound HTTPS to `api.securityscorecards.dev`, `api.osv.dev`, and `api.deps.dev`.
```powershell
cd c:\Users\dhara\Documents\Aashish\bear-supply-chain-poc
.\scripts\run-live.ps1
```
Default Scorecard queries are token-free. Never commit tokens or `.env` files.

## 6. Architecture
```mermaid
flowchart LR
  A["Pinned Public Repo (sample-manifest.yaml)"] --> B["Syft SBOM (CycloneDX JSON)"]
  B --> C["Normalizer & BFS Depth (pipeline/sbom.py)"]
  C --> D["GUAC / deps.dev Source Mapping"]
  D --> E["OpenSSF Scorecard (Token-free API)"]
  D --> F["OSV Exact Version Match"]
  E --> G["Normalized JSONL/CSV & Report"]
  F --> G
```

## 7. Repository Map
- [pipeline/](pipeline/) — SBOM parser, PURL normalizer, OSV/Scorecard/deps.dev clients, analyzer, report & SVG generators.
- [schemas/normalized-record.v1.json](schemas/normalized-record.v1.json) — versioned JSON schema.
- [scripts/](scripts/) — [run-offline.ps1](scripts/run-offline.ps1) and [run-live.ps1](scripts/run-live.ps1).
- [testdata/](testdata/) — deterministic offline fixtures (6 CycloneDX SBOMs + Scorecard/OSV/mapping fixtures).
- [tests/test_pipeline.py](tests/test_pipeline.py) — offline unit & integration tests.
- [guac/docker-compose.yml](guac/docker-compose.yml) — ephemeral in-memory GUAC compose config.
- [docs/METHOD.md](docs/METHOD.md), [docs/DATA-DICTIONARY.md](docs/DATA-DICTIONARY.md), [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md), [docs/evidence/claim-to-evidence.md](docs/evidence/claim-to-evidence.md).

## 8. Sample Design
Six pinned public GitHub roots (2 per ecosystem) in [sample-manifest.yaml](sample-manifest.yaml):
| Sample ID | Ecosystem | Repo | Pinned Ref | Manifests |
|---|---|---|---|---|
| `npm-express` | npm | `https://github.com/expressjs/express` | `4.21.2` | `package.json`, `package-lock.json` |
| `npm-axios` | npm | `https://github.com/axios/axios` | `v1.7.9` | `package.json`, `package-lock.json` |
| `pypi-requests` | pypi | `https://github.com/psf/requests` | `v2.32.3` | `pyproject.toml`, `setup.py` |
| `pypi-click` | pypi | `https://github.com/pallets/click` | `8.1.8` | `pyproject.toml`, `requirements/tests.txt` |
| `go-cobra` | go | `https://github.com/spf13/cobra` | `v1.8.1` | `go.mod`, `go.sum` |
| `go-gin` | go | `https://github.com/gin-gonic/gin` | `v1.10.0` | `go.mod`, `go.sum` |

## 9. Tool-by-Tool Explanation
- **Syft:** Generates CycloneDX JSON SBOMs from static manifests without executing project code.
- **GUAC:** Ingests SBOMs and certifier metadata; because its quick-start backend is in-memory, all inputs/outputs are persisted in `out/`.
- **deps.dev:** Maps package PURLs to GitHub source repositories.
- **OpenSSF Scorecard:** Provides aggregate and check-level heuristics.
- **OSV:** Provides public vulnerability advisories matched by exact package version.

## 10. Data Model and Statuses
See [docs/DATA-DICTIONARY.md](docs/DATA-DICTIONARY.md) and [schemas/normalized-record.v1.json](schemas/normalized-record.v1.json). Missingness is never collapsed into `0` or `"safe"`.

## 11. Metrics and Formulas
See [docs/METHOD.md](docs/METHOD.md) for exact denominators, gap rates, sensitivity cutoffs, and shared exposure formulas.

## 12. Threshold Caveats
Candidate cutoffs (`7.0`/`8.0`/`9.0` for roots; `4.0`/`5.0`/`6.0` for dependencies) are exploratory. Scorecard's `Vulnerabilities` check is reported separately from OSV.

## 13. Results from the Latest Verified Run
- **Mode:** `offline` (synthetic fixtures)
- **Tests:** 7/7 passed (`python -m unittest discover -s tests -v`)
- **Reconciliation:** 6/6 roots valid (`input_components == analyzed + excluded`)
- **Full tables:** [reports/report.md](reports/report.md) and [docs/evidence/claim-to-evidence.md](docs/evidence/claim-to-evidence.md).

## 14. Reading the Report and Charts
Generated SVGs in [docs/evidence/](docs/evidence/README.md) (`before_after_view.svg`, `coverage_missingness.svg`) are data-driven visualizations from `out/normalized/records.jsonl`, not live screenshots.

## 15. Reproduce or Update the Sample
Pin a new commit SHA in [sample-manifest.yaml](sample-manifest.yaml), generate its CycloneDX SBOM with Syft, and re-run the pipeline.

## 16. Testing
Run `python -m unittest discover -s tests -v` to verify PURL normalization, CycloneDX graph/reconciliation, OSV exact-version matching, check gap rates, shared exposure, schema compliance, and offline network isolation.

## 17. Troubleshooting
- **Docker not running:** Start Docker Desktop before running `.\scripts\run-live.ps1`.
- **TLS/Proxy errors:** Ensure your corporate/local CA is trusted by Git/Go/Python.
- **429 Rate Limits:** Clients retry with bounded backoff and record `rate_limited` status.

## 18. Data Handling and Responsible Disclosure
See [SECURITY.md](SECURITY.md). Only public metadata and published OSV advisories are analyzed.

## 19. Limitations and Mentor Decisions
Open questions for mentors: sample stratification, defensible score thresholds, transitive depth caps, and unmapped source repository handling.

## 20. References
- [OpenSSF Scorecard](https://github.com/ossf/scorecard) · [Scorecard Checks](https://github.com/ossf/scorecard/blob/main/docs/checks.md)
- [Syft](https://github.com/anchore/syft) · [GUAC](https://github.com/guacsec/guac)
- [OSV-Scanner Output](https://google.github.io/osv-scanner/output/) · [Prior Scorecard Study](https://regmedia.co.uk/2022/08/12/openssfscorecards_paper.pdf)
