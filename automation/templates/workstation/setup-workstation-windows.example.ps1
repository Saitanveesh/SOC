<#
.SYNOPSIS
  TEMPLATE - fictional employee workstation setup (Windows).
  Do not run on lab hardware until the project lead and faculty
  approve the filled-in values.

  Dry-run is the default: the script only prints the plan and runs
  safe checks. With -Apply it creates the synthetic document
  folders and labelled fictional documents only. It downloads
  nothing, creates no user accounts, and installs no applications.
  Fictional accounts and approved applications are manual,
  instructor-led steps printed at the end.

.EXAMPLE
  .\setup-workstation-windows.example.ps1            # dry-run
  .\setup-workstation-windows.example.ps1 -Apply     # after approval
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [string]$TargetRoot = 'CONFIGURE'
)

$ErrorActionPreference = 'Stop'

# Folders from employee-template.json (synthetic_document_folders).
$Folders = @(
    'Documents\Training',
    'Documents\Finance-Examples',
    'Documents\Operations-Examples',
    'Desktop\Training-Shortcuts'
)
# Fictional people from employee-template.json. Printed only:
# the instructor creates these local accounts by hand.
$FictionalUsers = @(
    'aisha.example (Finance assistant, Finance)',
    'rohan.example (Support technician, IT Support)',
    'meera.example (Team lead, Operations)'
)

function Write-Step($Message) {
    if ($Apply) { Write-Host "[apply] $Message" }
    else        { Write-Host "[dry-run] would: $Message" }
}

if ($Apply -and $TargetRoot -eq 'CONFIGURE') {
    throw 'TargetRoot is still CONFIGURE. Pass the approved workstation folder, for example -TargetRoot C:\Users\Public\Training-Workstation'
}

# Checks that are safe in both modes.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "Running as administrator: $isAdmin (not required for folders/documents)"
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "Windows: $($os.Caption) build $($os.BuildNumber)"
Write-Host "Target folder: $TargetRoot"
if ($TargetRoot -ne 'CONFIGURE' -and (Test-Path $TargetRoot)) {
    Write-Host 'Target folder already exists; existing documents are kept.'
}

foreach ($folder in $Folders) {
    $path = Join-Path $TargetRoot $folder
    Write-Step "create folder $path"
    if ($Apply) {
        New-Item -ItemType Directory -Force -Path $path | Out-Null
    }
}

$Readme = @'
FICTIONAL TRAINING DOCUMENT - invented data, not real.

All documents in these folders are invented for security training
exercises. Never copy real personal or college documents onto this
machine. For the full document set run, from the repository copy:
  python generate-synthetic-documents.py <target-folder>
'@
$ReadmePath = Join-Path $TargetRoot 'Documents\Training\README-TRAINING.txt'
Write-Step "write labelled training readme $ReadmePath (only if absent)"
if ($Apply -and -not (Test-Path $ReadmePath)) {
    Set-Content -Path $ReadmePath -Value $Readme -Encoding UTF8
}

Write-Host ''
Write-Host 'Manual steps for the instructor (this script does not do them):'
foreach ($user in $FictionalUsers) {
    Write-Host " - Create fictional local account by hand: $user"
    Write-Host '   Set its password at build time; never write it in a file or Git.'
}
Write-Host ' - Install approved applications only from the verified offline package'
Write-Host '   (installer names and checksums: employee-template.json CONFIGURE slots).'
Write-Host ' - Set the browser homepage to the internal training page; no external sites.'
Write-Host ' - Confirm Sysmon and the Wazuh agent are sending events to the monitor.'
Write-Host ' - Take the training-baseline snapshot and test restore.'

if (-not $Apply) {
    Write-Host ''
    Write-Host 'Dry-run only. Nothing was changed.'
}
