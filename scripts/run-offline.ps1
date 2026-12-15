# Run deterministic offline tests and pipeline
Set-Location $PSScriptRoot\..
python -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python -m pipeline.cli --mode offline --base-dir .
exit $LASTEXITCODE
