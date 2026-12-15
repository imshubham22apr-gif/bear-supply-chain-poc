# Methodology: Sampling, Metrics, and Caveats

## 1. Sample Selection
- **Target:** 2 public GitHub roots per ecosystem (`npm`, `pypi`, `go`), 6 roots total.
- **Eligibility:** Public GitHub repo, static manifest/lockfile (`package-lock.json`, `pyproject.toml`, `go.mod`/`go.sum`) readable by Syft without executing project code, immutable commit SHA, and public license.
- **Bias:** Selected roots are high-visibility projects; findings are **not** statistically representative of any ecosystem.

## 2. Metric Definitions & Denominators
- **Scorecard Check Gap Rate:** `failing_roots / usable_roots` for each check (threshold `< 5.0`). Missing/inconclusive (`-1`) observations are excluded from the denominator and reported separately.
- **Dependency Coverage:** Distinctly tracks `input_components`, `analyzed_components`, `excluded_components` (with reasons), `edge_count`, `occurrence_count`, and `unique_package_versions`.
- **High-Score Root Sensitivity:** Exploratory cutoffs `>= 7.0`, `>= 8.0`, `>= 9.0` crossed with exact OSV advisory matches and low-score dependency cutoffs (`< 4.0`, `< 5.0`, `< 6.0`).
- **Overlap with OSV:** Scorecard's `Vulnerabilities` check is reported separately from OSV. `compute_non_vuln_mean()` computes a descriptive non-vulnerability check mean and is never labeled the official Scorecard aggregate.
- **Shared Exposure:** Counted by **distinct root projects** reaching each exact package-version PURL and mapped source repository.
