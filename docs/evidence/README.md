# Visual Evidence & Claim-to-Evidence Table

> **Note:** All diagrams below are **generated visualizations** from the offline fixture run (`bear-poc/out/normalized/records.jsonl`), not live screenshots.

## 1. Pipeline Diagram

```mermaid
flowchart LR
  A["Public Root Repo / Pinned Ref"] --> B["Syft SBOM (CycloneDX JSON)"]
  B --> C["Normalizer & Graph/Depth"]
  C --> D["GUAC Graph & Source Mapping (deps.dev)"]
  D --> E["OpenSSF Scorecard (Token-free API)"]
  D --> F["OSV Exact Version Match"]
  E --> G["Normalized JSONL / CSV & Report"]
  F --> G
```

## 2. Claim-to-Evidence Table

| Claim / Question | Evidence Artifact |
|---|---|
| Check-level Scorecard gap rates with missingness | `reports/report.md` (Section 3) |
| High-score root vs. OSV & low-score dependency sensitivity | `reports/report.md` (Section 5) |
| Shared exposure by distinct roots | `out/normalized/summary.csv` & `reports/report.md` (Section 6) |
| SBOM component reconciliation (`input = analyzed + excluded`) | `reports/report.md` (Section 4) |
