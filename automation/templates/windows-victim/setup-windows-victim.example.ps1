<#
.SYNOPSIS
  TEMPLATE - Windows victim VM setup plan. Do not run on lab hardware
  until the project lead and faculty approve the filled-in values and
  the hardware survey (docs/infrastructure.md) is complete.

  Dry-run is the default: the script only prints what it would do.
  Nothing is downloaded. Installers must already exist in the local
  offline folder named below, copied there by the approved process.

.EXAMPLE
  .\setup-windows-victim.example.ps1            # dry-run, prints plan
  .\setup-windows-victim.example.ps1 -Apply     # only after approval
#>
[CmdletBinding()]
param(
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

# ---- Fill these in locally. Never commit real values. -------------
$OfflineFolder      = 'C:\SOC-Offline\REPLACE-ME'   # installers live here
$SysmonExe          = Join-Path $OfflineFolder 'Sysmon64.exe'
$SysmonConfig       = Join-Path $OfflineFolder 'sysmon-config.xml'
$WazuhAgentMsi      = Join-Path $OfflineFolder 'wazuh-agent.msi'
$MonitorAddress     = 'REPLACE-ME'                  # monitor role address
$AgentName          = 'REPLACE-ME'                  # this VM's agent name
$EventLogSizeBytes  = 1073741824                    # 1 GB Security log
# -------------------------------------------------------------------

function Write-Step($Message) {
    if ($Apply) { Write-Host "[apply] $Message" }
    else        { Write-Host "[dry-run] would: $Message" }
}

# Refuse to apply with placeholders still in place.
if ($Apply -and ($OfflineFolder -like '*REPLACE-ME*' -or
                 $MonitorAddress -eq 'REPLACE-ME' -or
                 $AgentName -eq 'REPLACE-ME')) {
    throw 'Placeholder values are still set. Fill them in locally first.'
}

# Checks that are safe in both modes.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "Running as administrator: $isAdmin"
if ($Apply -and -not $isAdmin) {
    throw 'Re-run from an elevated PowerShell session to apply.'
}
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "Windows: $($os.Caption) build $($os.BuildNumber)"

foreach ($file in @($SysmonExe, $SysmonConfig, $WazuhAgentMsi)) {
    if (Test-Path $file) { Write-Host "Found offline installer: $file" }
    else { Write-Host "MISSING offline installer: $file" }
    if ($Apply -and -not (Test-Path $file)) {
        throw "Offline installer missing: $file"
    }
}

# 1. Audit policy: logon events the blue team needs to see.
Write-Step 'enable success+failure auditing for Logon and Account Logon'
if ($Apply) {
    auditpol /set /subcategory:'Logon' /success:enable /failure:enable
    auditpol /set /subcategory:'Account Logon' /success:enable /failure:enable
}

# 2. Event log sizes so exercise evidence is not overwritten early.
Write-Step "set Security event log size to $EventLogSizeBytes bytes"
if ($Apply) {
    wevtutil sl Security /ms:$EventLogSizeBytes
    wevtutil sl 'Microsoft-Windows-Sysmon/Operational' /ms:$EventLogSizeBytes
}

# 3. Sysmon with the reviewed configuration (automation/templates/sysmon).
Write-Step "install Sysmon from $SysmonExe with $SysmonConfig"
if ($Apply) {
    & $SysmonExe -accepteula -i $SysmonConfig
}

# 4. Wazuh agent pointing at the monitor role only.
Write-Step "install Wazuh agent, manager $MonitorAddress, name $AgentName"
if ($Apply) {
    $msiArgs = @('/i', $WazuhAgentMsi, '/q',
                 "WAZUH_MANAGER=$MonitorAddress",
                 "WAZUH_AGENT_NAME=$AgentName")
    Start-Process msiexec.exe -ArgumentList $msiArgs -Wait
    Start-Service WazuhSvc
}

# 5. Reminders this script cannot do for you.
Write-Host ''
Write-Host 'Manual steps still required (see windows-victim-checklist.md):'
Write-Host ' - Fictional employee accounts and synthetic documents only'
Write-Host ' - Approved desktop + training applications from offline media'
Write-Host ' - Host folder and clipboard sharing disabled in the hypervisor'
Write-Host ' - No route to internet or campus network (acceptance test)'
Write-Host ' - Clean snapshot taken, restore tested, THEN first exercise'

if (-not $Apply) {
    Write-Host ''
    Write-Host 'Dry-run only. Nothing was changed.'
}
