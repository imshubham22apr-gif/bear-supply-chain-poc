# BEAR Inherited Supply Chain Risk POC — Design Document

**Version:** 0.1.0 (Exploratory Pipeline Feasibility Study)  
**Date:** 2026-12-15  
**Researcher:** Aashish Pandit (`@imshubham22apr-gif`)

## 1. Purpose and Scope

This POC tests the feasibility of a reproducible pipeline for the OpenSSF BEAR Winter 2027 mentorship project, *"Measuring Inherited Supply Chain Risk Across Open Source Ecosystems."* It is **not** a statistically representative study of npm, PyPI, or Go; it is a small, traceable feasibility dataset (2 roots per ecosystem, 6 roots total) designed to answer three exploratory questions:

1. Which OpenSSF Scorecard checks most often have a failing result in the selected sample, and how does this differ among npm, PyPI, and Go roots?
2. Among roots with relatively high Scorecard results, how often does the observed dependency tree include a package version with a public OSV advisory or a source repository with a low Scorecard result?
3. Are the same package versions or source repositories visible in the dependency trees of multiple selected roots?

## 2. Sample Selection & Eligibility Rules

### Eligibility Criteria
Each candidate root repository must satisfy:
- **Public GitHub repository** with clear ecosystem/package identity (npm, PyPI, or Go).
- **Static dependency manifest or lockfile** (`package-lock.json`, `requirements.txt`/`pyproject.toml`, `go.mod`/`go.sum`) interpretable by Syft without executing project code or install scripts.
- **Accessible pinned commit SHA** (recorded in `sample-manifest.yaml`).
- **Adequate public metadata** (open-source license, public Scorecard/OSV/deps.dev visibility).

### Exclusion & Smoke-Test Rule
If a candidate cannot produce a meaningful SBOM or be matched by Scorecard/GUAC, its exclusion reason is retained in `sample-manifest.yaml` and a replacement is selected. If fewer than two usable roots per ecosystem are available, the run is labeled a **pipeline smoke test** and cross-ecosystem rate comparisons are omitted.

## 3. Data Model & Missingness Rules

The normalized output follows `schemas/normalized-record.v1.json`. Raw tool outputs (`out/raw/`) are never overwritten during normalization.

### Explicit Missingness States
Missing data is never collapsed into `0` or `"safe"`. Every observation carries a `collection_status` from:
- `observed`: data returned and parsed.
- `no_public_record`: API/certifier returned no record for this identifier.
- `no_vuln_certified`: explicit `NoVuln` certification from GUAC/OSV.
- `not_scanned`: intentionally skipped or out of scope.
- `source_unmapped`: package PURL could not be mapped to a GitHub source repository.
- `unsupported_identifier`: PURL/ecosystem not supported by the target tool.
- `incomplete_sbom_graph`: SBOM lacked dependency relationship edges.
- `rate_limited`: external API returned HTTP 429 or secondary rate limit.
- `query_failed`: network/tool error (status recorded without secrets).

## 4. Metric Definitions & Denominators

1. **Scorecard Check Gap Rate:**  
   $$\text{Gap Rate}(c) = \frac{\text{roots with failing check } c}{\text{roots with usable observation for check } c}$$  
   Missing/inconclusive check results (`-1` or unavailable) are excluded from the denominator and reported separately.
2. **Dependency Coverage:**  
   Reported separately as **component occurrences**, **unique package-version nodes** (distinct PURLs with version), **dependency graph edges**, and **distinct root projects**.
3. **High-Score Root Sensitivity (Exploratory):**  
   Evaluated at candidate aggregate cutoffs **7.0**, **8.0**, and **9.0** (out of 10).
4. **Low-Score Dependency Sensitivity (Exploratory):**  
   Evaluated at candidate dependency source-repo aggregate cutoffs **4.0**, **5.0**, and **6.0**, with unmapped/missing scores in a separate bucket.
5. **Overlap with OSV:**  
   Scorecard's `Vulnerabilities` check is reported separately from OSV advisory matches. Any derived mean excluding `Vulnerabilities` is labeled **descriptive non-vulnerability check mean** and never called the official Scorecard aggregate.
6. **Shared Exposure:**  
   Counted by **distinct root projects** reaching each exact package-version PURL and each mapped source repository.

## 5. Open Design Questions for Mentors

1. **Sample size & stratification:** How should future samples balance popular vs. long-tail packages?
2. **Threshold selection:** Which aggregate or check-level cutoffs are defensible for "high-score root" and "low-score dependency"?
3. **Graph depth:** Should transitive depth be capped or weighted?
4. **Missingness handling:** How should unmapped source repositories (e.g., monorepos, non-GitHub hosts) be treated in ecosystem comparisons?
5. **Fair reporting:** What aggregation level best avoids shaming individual maintainers while keeping findings actionable?
