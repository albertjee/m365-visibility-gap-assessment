<#
.SYNOPSIS
    Runs an offline smoke test for the M365 assessment tool.

.DESCRIPTION
    This test uses -SkipGraphConnect and a reduced collector set to validate:
    - module loading
    - run context creation
    - output folder creation
    - finding generation
    - Markdown report generation
    - evidence manifest generation
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ScriptRoot = Split-Path -Parent $PSScriptRoot
$SmokeConfig = Join-Path $ScriptRoot "tests\sample-data\smoke.assessment.config.json"
$MainScript = Join-Path $ScriptRoot "Start-M365VisibilityGapAssessment.ps1"

if (-not (Test-Path $SmokeConfig)) {
    throw "Smoke config not found: $SmokeConfig"
}

if (-not (Test-Path $MainScript)) {
    throw "Main script not found: $MainScript"
}

Write-Host "Running offline smoke test..."
& $MainScript -ConfigPath $SmokeConfig -SkipGraphConnect -SkipExchangeConnect -SkipPurviewConnect

$ReportPath = Join-Path $ScriptRoot "output\reports\M365VisibilityGapAssessment.md"
$FindingsPath = Join-Path $ScriptRoot "output\findings\findings.json"
$ManifestPath = Join-Path $ScriptRoot "output\evidence\evidence-manifest.csv"

if (-not (Test-Path $ReportPath)) {
    throw "Smoke test failed: report not generated."
}

if (-not (Test-Path $FindingsPath)) {
    throw "Smoke test failed: findings JSON not generated."
}

if (-not (Test-Path $ManifestPath)) {
    throw "Smoke test failed: evidence manifest not generated."
}

Write-Host "Smoke test passed."
Write-Host "Report: $ReportPath"
Write-Host "Findings: $FindingsPath"
Write-Host "Manifest: $ManifestPath"
