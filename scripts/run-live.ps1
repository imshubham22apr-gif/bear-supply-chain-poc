# Explicit live run (requires Docker Desktop running for Syft & GUAC)
Set-Location $PSScriptRoot\..
docker info --format '{{.ServerVersion}}' 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker daemon is not running. Start Docker Desktop to run Syft (anchore/syft:v1.18.1) and GUAC (ghcr.io/guacsec/guac:v0.10.0)."
    exit 1
}
python -m pipeline.cli --mode live --base-dir .
exit $LASTEXITCODE
