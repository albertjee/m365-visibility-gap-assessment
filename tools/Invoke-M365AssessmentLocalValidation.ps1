<#
.SYNOPSIS
    Runs local validation for the M365 Visibility Gap Assessment Tool.

.DESCRIPTION
    Executes config validation, clears prior output, runs offline smoke test,
    and runs Pester unit tests.

.NOTES
    This does not connect to a live tenant.
#>

[CmdletBinding()]
param(
    [switch]$SkipPester
)

$ErrorActionPreference = "Stop"
$ScriptRoot = Split-Path -Parent $PSScriptRoot

Write-Host "=== M365 Assessment Local Validation ==="

Write-Host "`n[1/4] Validating example config..."
& (Join-Path $PSScriptRoot "Validate-M365AssessmentConfig.ps1") -ConfigPath (Join-Path $ScriptRoot "assessment.config.example.json")

Write-Host "`n[2/4] Clearing output..."
& (Join-Path $PSScriptRoot "Clear-M365AssessmentOutput.ps1") -Confirm:$false

Write-Host "`n[3/4] Running offline smoke test..."
& (Join-Path $PSScriptRoot "Test-M365AssessmentSmoke.ps1")

if (-not $SkipPester) {
    Write-Host "`n[4/4] Running Pester tests..."
    Invoke-Pester (Join-Path $ScriptRoot "tests\unit")
}
else {
    Write-Host "`n[4/4] Skipping Pester tests by request."
}

Write-Host "`nValidation complete."
Write-Host "Review output/reports/M365VisibilityGapAssessment.md"
Write-Host "Review output/findings/findings.json"
Write-Host "Review output/evidence/evidence-manifest.csv"
