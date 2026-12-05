param(
    [ValidateSet('smoke', 'scale', 'reconnect', 'live', 'profile', 'traffic')]
    [string]$Suite = 'smoke'
)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    docker build -t session-finder-dev .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    docker run --rm --mount "type=bind,source=${PWD},target=/work" -v session-finder-registry:/usr/local/cargo/registry session-finder-dev sh build.sh
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    docker build -f tests/Dockerfile.vm -t session-finder-vm .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    docker run --rm --network none --mount "type=bind,source=${PWD},target=/work,readonly" session-finder-vm $Suite
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
