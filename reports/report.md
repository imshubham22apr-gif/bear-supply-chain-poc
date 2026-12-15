# BEAR Inherited Supply Chain Risk POC — Exploratory Report (live mode)

**Run Timestamp (UTC):** `2026-12-15T15:22:42Z` | **Mode:** `live` | **Roots:** `6`

> **Scope Notice:** In this exploratory sample, results reflect pipeline feasibility on a small, non-random set of repositories. They do **not** claim statistical significance, ecosystem prevalence, or causation.

## 1. Sample Selection & Exclusions
| Sample ID | Ecosystem | Repo | Pinned Ref | Status |
|---|---|---|---|---|
| npm-express | npm | https://github.com/expressjs/express | `4.21.2` | included |
| npm-axios | npm | https://github.com/axios/axios | `v1.7.9` | included |
| pypi-requests | pypi | https://github.com/psf/requests | `v2.32.3` | included |
| pypi-click | pypi | https://github.com/pallets/click | `8.1.8` | included |
| go-cobra | go | https://github.com/spf13/cobra | `v1.8.1` | included |
| go-gin | go | https://github.com/gin-gonic/gin | `v1.10.0` | included |

## 2. Root Scorecard Overview
| Sample ID | Aggregate | Non-Vuln Mean (Descriptive) | Status | Scan Date |
|---|---|---|---|---|
| npm-express | 8.9 | 8.4 | observed | 2026-12-14T21:20:46Z |
| npm-axios | 7.4 | 6.77 | observed | 2026-11-30 |
| pypi-requests | 7.7 | 7.54 | observed | 2026-11-30 |
| pypi-click | None | None | no_public_record | None |
| go-cobra | 5.4 | 4.92 | observed | 2026-11-30 |
| go-gin | 6.2 | 5.67 | observed | 2026-11-30 |

## 3. Scorecard Check Gap Rates (Threshold < 5.0)
| Check | Failing | Usable | Missing | Gap Rate |
|---|---|---|---|---|
| Binary-Artifacts | 0 | 5 | 1 | 0.0 |
| Branch-Protection | 1 | 2 | 4 | 0.5 |
| CI-Tests | 0 | 1 | 5 | 0.0 |
| CII-Best-Practices | 5 | 5 | 1 | 1.0 |
| Code-Review | 0 | 5 | 1 | 0.0 |
| Contributors | 0 | 1 | 5 | 0.0 |
| Dangerous-Workflow | 0 | 5 | 1 | 0.0 |
| Dependency-Update-Tool | 0 | 1 | 5 | 0.0 |
| Fuzzing | 4 | 5 | 1 | 0.8 |
| License | 0 | 5 | 1 | 0.0 |
| Maintained | 2 | 5 | 1 | 0.4 |
| Packaging | 0 | 4 | 2 | 0.0 |
| Pinned-Dependencies | 2 | 5 | 1 | 0.4 |
| SAST | 2 | 5 | 1 | 0.4 |
| Security-Policy | 1 | 5 | 1 | 0.2 |
| Signed-Releases | 1 | 1 | 5 | 1.0 |
| Token-Permissions | 1 | 5 | 1 | 0.2 |
| Vulnerabilities | 0 | 1 | 5 | 0.0 |

## 4. SBOM Completeness & Reconciliation
| Sample ID | Input | Analyzed | Excluded | Edges | Unique PURLs | Valid |
|---|---|---|---|---|---|---|
| npm-express | 9 | 0 | 9 | 0 | 0 | True |
| npm-axios | 37 | 9 | 28 | 0 | 9 | True |
| pypi-requests | 12 | 2 | 10 | 0 | 2 | True |
| pypi-click | 10 | 0 | 10 | 0 | 0 | True |
| go-cobra | 11 | 4 | 7 | 0 | 4 | True |
| go-gin | 40 | 29 | 11 | 0 | 29 | True |

## 5. High-Score Root Sensitivity (Exploratory)
| High Root Cutoff | Included Roots | Roots w/ OSV Match | Low Dep (<4.0) | Low Dep (<5.0) | Low Dep (<6.0) | Unknown Dep Score |
|---|---|---|---|---|---|---|
| >= 7.0 | 3 | 1 | 2 | 2 | 2 | 0 |
| >= 8.0 | 1 | 0 | 0 | 0 | 0 | 0 |
| >= 9.0 | 0 | 0 | 0 | 0 | 0 | 0 |

## 6. Shared Exposure (Distinct Roots)
- Shared exact package-version PURLs (>1 root): **1**
- Shared mapped source repositories (>1 root): **0**

## 7. Limitations & Open Mentor Decisions
- Sample size is 2 roots per ecosystem (6 total); not representative.
- Thresholds (7/8/9 for roots, 4/5/6 for dependencies) are exploratory.
- Missing Scorecard/source/OSV records are preserved explicitly and never treated as zero or safe.
