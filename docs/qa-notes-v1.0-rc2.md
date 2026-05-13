# QA Notes — Rev 1.1 v1.0 RC2

## Purpose

RC2 is a QA/hardening pass over RC1.

## Primary Fix Area

RC1 introduced a release-candidate runner and smoke-test framework, but several normalizers assumed live collector data existed. That could cause failures when:

- a collector was skipped;
- a collector failed;
- a collector returned no data;
- the tool was run in offline smoke-test mode.

RC2 patches normalizers to handle null or empty collector data safely.

## Updated Smoke Test

The RC2 smoke-test configuration enables all collectors while running with:

```powershell
-SkipGraphConnect -SkipExchangeConnect -SkipPurviewConnect
```

This is intended to verify that skipped collectors and empty raw data do not prevent:

- finding generation;
- Markdown report generation;
- findings JSON/CSV export;
- evidence manifest creation.

## Important Note

The environment used to package this ZIP does not include PowerShell, so Pester and runtime smoke tests could not be executed inside the packaging container. The scripts and tests are included for local validation on a PowerShell-enabled workstation.

## Recommended Local Validation

```powershell
.\tools\Clear-M365AssessmentOutput.ps1 -Confirm:$false
.\tools\Test-M365AssessmentSmoke.ps1
Invoke-Pester .\tests\unit
```

## Expected Result

The smoke test should generate:

```text
output/reports/M365VisibilityGapAssessment.md
output/findings/findings.json
output/findings/findings.csv
output/evidence/evidence-manifest.csv
```

## Scope Not Changed

RC2 does not add a new assessment domain. It is a stability and QA pass.
