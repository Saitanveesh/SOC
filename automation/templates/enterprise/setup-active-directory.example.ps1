<#
.SYNOPSIS
  Active Directory preparation checklist for the SOC training range.

.DESCRIPTION
  Dry-run by default: prints the planned steps and checks only.
  Nothing is installed and no account is created unless an
  administrator runs this in the college lab with -Apply after
  filling every CONFIGURE value and confirming faculty approval.
  Passwords are never stored in this file; the administrator is
  prompted interactively in Apply mode. Official licensed Windows
  Server media only.
#>
param(
    [switch]$Apply
)

$DomainName = "corp.lab.example"
$MediaSha256 = "CONFIGURE"
$OrganizationalUnits = @("Employees", "Workstations", "Servers", "ServiceAccounts")
$Groups = @("GRP-Employees", "GRP-IT-Helpdesk", "GRP-FileShare-Read", "GRP-FileShare-Write")
$FictionalUsers = @("fictional.employee", "fictional.manager", "fictional.helpdesk")

Write-Host "SOC enterprise template: Active Directory ($DomainName)"
Write-Host "Mode: $(if ($Apply) { 'APPLY' } else { 'DRY-RUN (no changes)' })"

$IsAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "Administrator session: $IsAdmin"
Write-Host "Planned OUs: $($OrganizationalUnits -join ', ')"
Write-Host "Planned groups: $($Groups -join ', ')"
Write-Host "Planned fictional users: $($FictionalUsers -join ', ')"
Write-Host "Checklist: audit logon + account management, lockout policy,"
Write-Host "  Sysmon + Wazuh agent, clean snapshot before exercises."

if (-not $Apply) {
    Write-Host "Dry-run only. Re-run with -Apply in the lab to proceed."
    exit 0
}
if ($MediaSha256 -eq "CONFIGURE") {
    Write-Error "Fill the official media SHA-256 (CONFIGURE) before Apply mode."
    exit 1
}
if (-not $IsAdmin) {
    Write-Error "Apply mode needs an administrator session."
    exit 1
}
Write-Host "Apply mode is an instructor-supervised lab step."
Write-Host "Promote the domain controller with the Server Manager wizard or"
Write-Host "Install-ADDSForest using a password entered interactively,"
Write-Host "then create the OUs, groups and fictional users above."
Write-Host "This template deliberately does not store any password."
