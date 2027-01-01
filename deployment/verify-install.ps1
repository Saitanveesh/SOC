# Verify a SOC Platform installation on Windows without changing anything.
# NOTE: written to be simple and reviewable; verify on the target machine.
param([string]$DataDir = "$env:LOCALAPPDATA\soc-platform")
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$fail = $false
function Check($name, $ok) {
    if ($ok) { Write-Host "OK   $name" } else { Write-Host "FAIL $name"; $script:fail = $true }
}
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command py -ErrorAction SilentlyContinue }
Check "python present" ($null -ne $python)
if ($python) {
    & $python.Source -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
    Check "python >= 3.11" ($LASTEXITCODE -eq 0)
}
Check "backend package" (Test-Path (Join-Path $Root "src\soc"))
Check "frontend files" ((Test-Path (Join-Path $Root "web\index.html")) -and
    (Test-Path (Join-Path $Root "web\app.js")) -and (Test-Path (Join-Path $Root "web\styles.css")))
$envFile = Join-Path $DataDir "soc.env"
Check "no placeholder in env file" ((-not (Test-Path $envFile)) -or
    (-not (Select-String -Path $envFile -Pattern "\{\{" -Quiet)))
Check "data directory" (Test-Path $DataDir)
if ($fail) { Write-Host "Verification FAILED - see above."; exit 1 }
Write-Host "Verification passed."
