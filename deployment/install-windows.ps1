# SOC Platform installer for Windows. Offline: downloads nothing, installs
# no packages. Default is check / dry-run; pass -Apply to create local files.
# Usage: powershell -ExecutionPolicy Bypass -File deployment\install-windows.ps1 [-Apply] [-DataDir DIR]
# NOTE: written to be simple and reviewable; verify on the target machine
# before relying on it (see docs/deployment.md).
param(
    [switch]$Apply,
    [string]$DataDir = "$env:LOCALAPPDATA\soc-platform"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Write-Host "SOC Platform install (Windows) - mode: $(if ($Apply) { 'apply' } else { 'check (dry-run)' })"
Write-Host "Repository: $Root"
Write-Host "Data directory: $DataDir"

if ($DataDir -match "\{\{.*\}\}" -or $Root -match "\{\{.*\}\}") {
    throw "Placeholder value detected. Replace {{PLACEHOLDER}} values before running with -Apply."
}
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command py -ErrorAction SilentlyContinue }
if (-not $python) {
    throw "Python not found. Install Python 3.11+ from your offline media first; this script downloads nothing."
}
& $python.Source -c "import sys; print('Python:', sys.version.split()[0]); sys.exit(0 if sys.version_info >= (3, 11) else 'ERROR: Python 3.11 or newer is required.')"
if ($LASTEXITCODE -ne 0) { throw "Python version check failed." }

foreach ($f in @("src\soc", "web\index.html", "web\app.js", "web\styles.css")) {
    if (Test-Path (Join-Path $Root $f)) { Write-Host "found: $f" }
    else { throw "MISSING: $f" }
}
Write-Host "Dependencies: Python standard library only (see package-manifest.txt). Nothing to download."

if (-not $Apply) {
    Write-Host "Dry run only. Re-run with -Apply to create the data directory, local env file and database."
    exit 0
}

New-Item -ItemType Directory -Force -Path $DataDir, "$DataDir\backups", "$DataDir\logs" | Out-Null
$envFile = Join-Path $DataDir "soc.env"
if (-not (Test-Path $envFile)) {
    (Get-Content (Join-Path $Root "deployment\env.example")) -replace "\{\{SOC_DATA_DIR\}\}", $DataDir |
        Set-Content -Encoding ASCII $envFile
    Write-Host "Wrote $envFile (edit before first start; contains no secrets by default)."
} else {
    Write-Host "Keeping existing $envFile"
}
Write-Host "Initialising database (init-db)..."
$env:SOC_DATA_DIR = $DataDir
$env:PYTHONPATH = Join-Path $Root "src"
& $python.Source -m soc init-db --db "$DataDir\soc.db"
if ($LASTEXITCODE -ne 0) { throw "init-db failed." }
Write-Host "Done. Next: create the admin account and start the server - see docs/deployment.md."
Write-Host "  python -m soc create-user --db $DataDir\soc.db --username admin --role admin"
