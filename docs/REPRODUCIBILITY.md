# Reproducibility Runbook

## 1. Offline Deterministic Mode (No Network, No Docker, No Tokens)
```powershell
cd c:\Users\dhara\Documents\Aashish\bear-supply-chain-poc
.\scripts\run-offline.ps1
```
- Runs `python -m unittest discover -s tests -v` (7 tests, including network-isolation mock).
- Runs `python -m pipeline.cli --mode offline --base-dir .`.
- Outputs: `out/normalized/records.jsonl`, `out/normalized/summary.csv`, `reports/report.md`, and `docs/evidence/*.svg`.

## 2. Live Mode (Requires Docker Desktop + Network)
```powershell
cd c:\Users\dhara\Documents\Aashish\bear-supply-chain-poc
.\scripts\run-live.ps1
```
- **GUAC Persistence Note:** `guac/docker-compose.yml` uses GUAC's in-memory backend (`ghcr.io/guacsec/guac:v0.10.0`), which is ephemeral. All input SBOMs, normalized records, and reports are persisted on disk in `out/` and `reports/`.
- **Token Policy:** Default Scorecard queries use the token-free public API (`https://api.securityscorecards.dev`). Never commit tokens or `.env` files.
