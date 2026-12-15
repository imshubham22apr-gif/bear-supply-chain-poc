# BEAR Inherited Supply Chain Risk POC

Exploratory proof-of-concept for the OpenSSF BEAR Winter 2027 mentorship project: *"Measuring Inherited Supply Chain Risk Across Open Source Ecosystems."*

## Quick Start (Offline Deterministic Mode)

```powershell
cd bear-poc
.\scripts\run-offline.ps1
```

## Repository Structure

- `DESIGN.md` — sample eligibility, metric definitions, missingness rules, and open mentor questions.
- `sample-manifest.yaml` — 6 pinned public GitHub roots (2 npm, 2 PyPI, 2 Go).
- `pinned-sources.json` — pinned tool/container versions.
- `schemas/normalized-record.v1.json` — versioned output schema.
- `pipeline/` — CycloneDX parser, PURL normalizer, OSV exact-version matcher, Scorecard/deps.dev clients, analyzer, and report generator.
- `testdata/` — deterministic offline fixtures.
- `tests/` — offline unit & integration tests (`python -m unittest discover -s tests -v`).
- `out/normalized/` — generated `records.jsonl` and `summary.csv`.
- `reports/report.md` — generated exploratory report.
- `docs/evidence/README.md` — pipeline diagram and claim-to-evidence table.

## Limitations

- This is a small, non-random pipeline feasibility study, not a claim about whole-ecosystem prevalence.
- Live Syft/GUAC execution requires Docker Desktop to be running (`.\scripts\run-live.ps1`).
