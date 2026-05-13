<#
.SYNOPSIS
    Validates an M365 Visibility Gap Assessment config file before running.

.DESCRIPTION
    Performs local-only validation of config shape and high-risk omissions.
    Does not connect to Microsoft 365.
#>

[CmdletBinding()]
param(
    [string]$ConfigPath = ".\assessment.config.json"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $ConfigPath)) {
    throw "Config file not found: $ConfigPath"
}

$Config = Get-Content $ConfigPath -Raw | ConvertFrom-Json
$Issues = New-Object System.Collections.Generic.List[object]

function Add-Issue {
    param(
        [string]$Severity,
        [string]$Code,
        [string]$Message
    )
    $Issues.Add([pscustomobject]@{
        Severity = $Severity
        Code = $Code
        Message = $Message
    })
}

if ([string]::IsNullOrWhiteSpace($Config.ClientName) -or $Config.ClientName -eq "Contoso Ltd") {
    Add-Issue -Severity "Warning" -Code "CFG-CLIENT" -Message "ClientName is blank or still set to sample value."
}

if ([string]::IsNullOrWhiteSpace($Config.TenantPrimaryDomain)) {
    Add-Issue -Severity "Warning" -Code "CFG-DOMAIN" -Message "TenantPrimaryDomain is blank."
}

if ($null -eq $Config.Collectors) {
    Add-Issue -Severity "Error" -Code "CFG-COLLECTORS" -Message "Collectors block is missing."
}

if ($Config.Collectors.BreakGlassReadiness -eq $true -and @($Config.BreakGlassUserPrincipalNames).Count -lt 2) {
    Add-Issue -Severity "Warning" -Code "CFG-BG" -Message "BreakGlassReadiness is enabled, but fewer than two break-glass UPNs are configured."
}

if ($Config.Collectors.ExecutiveProtection -eq $true -and [string]::IsNullOrWhiteSpace($Config.ExecutiveGroupName)) {
    Add-Issue -Severity "Warning" -Code "CFG-EXEC" -Message "ExecutiveProtection is enabled, but ExecutiveGroupName is blank."
}

if ($Config.Collectors.MailboxPersistence -eq $true -and [int]$Config.MailboxCollectionLimit -eq 0) {
    Add-Issue -Severity "Warning" -Code "CFG-MBX-LIMIT" -Message "MailboxPersistence is enabled with MailboxCollectionLimit=0. This may be slow in large tenants."
}

if ($Config.Collectors.MailboxPersistence -eq $true -and $Config.CollectInboxRules -eq $true -and [int]$Config.MailboxCollectionLimit -eq 0) {
    Add-Issue -Severity "Warning" -Code "CFG-INBOX-RULES" -Message "CollectInboxRules=true with no mailbox limit. Inbox rule collection can be expensive."
}

if ($Config.PilotCollectionLimit -lt 0) {
    Add-Issue -Severity "Error" -Code "CFG-PILOT-LIMIT" -Message "PilotCollectionLimit cannot be negative."
}

if ($Config.MaxGraphRetries -lt 1) {
    Add-Issue -Severity "Error" -Code "CFG-RETRIES" -Message "MaxGraphRetries should be at least 1."
}

if ($Config.GraphRetryBaseSeconds -lt 1) {
    Add-Issue -Severity "Error" -Code "CFG-RETRY-BASE" -Message "GraphRetryBaseSeconds should be at least 1."
}

$EnabledCollectors = @()
foreach ($Prop in $Config.Collectors.PSObject.Properties) {
    if ($Prop.Value -eq $true) { $EnabledCollectors += $Prop.Name }
}

if ($EnabledCollectors.Count -eq 0) {
    Add-Issue -Severity "Error" -Code "CFG-NO-COLLECTORS" -Message "No collectors are enabled."
}

Write-Host "Config validation complete: $ConfigPath"
Write-Host "Enabled collectors: $($EnabledCollectors -join ', ')"

if ($Issues.Count -eq 0) {
    Write-Host "No config issues detected."
}
else {
    $Issues | Sort-Object Severity, Code | Format-Table -AutoSize
}

$ErrorCount = @($Issues | Where-Object Severity -eq "Error").Count
if ($ErrorCount -gt 0) {
    throw "Config validation failed with $ErrorCount error(s)."
}
