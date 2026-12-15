# BEAR Inherited Supply Chain Risk POC — Exploratory Report (offline_fixture mode)

**Run Timestamp (UTC):** `2026-12-15T14:05:13Z` | **Mode:** `offline_fixture` | **Roots:** `6`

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
| npm-express | 8.4 | 6.5 | observed | 2026-12-10 |
| npm-axios | 7.6 | 6.67 | observed | 2026-12-10 |
| pypi-requests | 8.9 | 9.0 | observed | 2026-12-10 |
| pypi-click | 7.2 | 6.33 | observed | 2026-12-10 |
| go-cobra | 8.1 | 8.0 | observed | 2026-12-10 |
| go-gin | 9.1 | 9.33 | observed | 2026-12-10 |

## 3. Scorecard Check Gap Rates (Threshold < 5.0)
| Check | Failing | Usable | Missing | Gap Rate |
|---|---|---|---|---|
| Branch-Protection | 0 | 5 | 1 | 0.0 |
| Maintained | 0 | 6 | 0 | 0.0 |
| Pinned-Dependencies | 3 | 6 | 0 | 0.5 |
| Vulnerabilities | 0 | 6 | 0 | 0.0 |

## 4. SBOM Completeness & Reconciliation
| Sample ID | Input | Analyzed | Excluded | Edges | Unique PURLs | Valid |
|---|---|---|---|---|---|---|
| npm-express | 3 | 2 | 1 | 2 | 2 | True |
| npm-axios | 1 | 1 | 0 | 1 | 1 | True |
| pypi-requests | 1 | 1 | 0 | 1 | 1 | True |
| pypi-click | 1 | 1 | 0 | 1 | 1 | True |
| go-cobra | 1 | 1 | 0 | 1 | 1 | True |
| go-gin | 1 | 1 | 0 | 1 | 1 | True |

## 5. High-Score Root Sensitivity (Exploratory)
| High Root Cutoff | Included Roots | Roots w/ OSV Match | Low Dep (<4.0) | Low Dep (<5.0) | Low Dep (<6.0) | Unknown Dep Score |
|---|---|---|---|---|---|---|
| >= 7.0 | 6 | 1 | 1 | 1 | 2 | 2 |
| >= 8.0 | 4 | 1 | 1 | 1 | 1 | 2 |
| >= 9.0 | 1 | 0 | 0 | 0 | 0 | 1 |

## 6. Shared Exposure (Distinct Roots)
- Shared exact package-version PURLs (>1 root): **3**
- Shared mapped source repositories (>1 root): **2**

## 7. Limitations & Open Mentor Decisions
- Sample size is 2 roots per ecosystem (6 total); not representative.
- Thresholds (7/8/9 for roots, 4/5/6 for dependencies) are exploratory.
- Missing Scorecard/source/OSV records are preserved explicitly and never treated as zero or safe.
