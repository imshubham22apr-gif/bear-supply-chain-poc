# Claim-to-Evidence Table

| Claim / Metric | Source / Command | Measured Result (Offline Fixture Run) | Denominator / Scope | Timestamp | Caveat |
|---|---|---|---|---|---|
| Offline pipeline & tests pass without network | `.\scripts\run-offline.ps1` | 7/7 tests pass, exit code `0` | 7 unit/integration tests | 2026-12-15 | Uses synthetic fixtures in `testdata/` |
| SBOM component reconciliation (`input = analyzed + excluded`) | `reports/report.md` (Section 4) | 6/6 roots valid (`npm-express`: 3 = 2 + 1; others: 1 = 1 + 0) | 6 roots | 2026-12-15 | Synthetic CycloneDX 1.5 SBOMs |
| High-score root sensitivity (`>= 7.0` / `8.0` / `9.0`) | `reports/report.md` (Section 5) | 6 / 4 / 1 roots included; 1 root w/ OSV match (`npm-express`) | 6 roots | 2026-12-15 | Exploratory thresholds only |
| Shared exposure by distinct roots | `out/normalized/summary.csv` | 3 shared PURLs (`debug@4.3.7`, `urllib3@2.2.3`, `x/sys@v0.25.0`), 2 roots each | 6 roots | 2026-12-15 | Fixture data |
| Live Syft/GUAC execution | `.\scripts\run-live.ps1` | Blocked: Docker daemon not running | N/A | 2026-12-15 | Requires Docker Desktop |
