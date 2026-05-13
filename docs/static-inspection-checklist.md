# Static Inspection Checklist — Rev 1.1 v1.0 RC3

Use this before the next build or live pilot.

## Repository Structure

- `Start-M365VisibilityGapAssessment.ps1` exists.
- `assessment.config.example.json` exists.
- `modules/Collectors` contains expected collectors.
- `modules/Normalizers` contains expected normalizers.
- `modules/Findings` contains finding rules.
- `modules/Reporting` contains report/export utilities.
- `tools` contains validation and smoke-test scripts.
- `docs` contains operator-facing runbooks.

## Local Test Commands

```powershell
.\tools\Validate-M365AssessmentConfig.ps1 -ConfigPath .\assessment.config.example.json
.\tools\Test-M365AssessmentSmoke.ps1
Invoke-Pester .\tests\unit
```

## Review Targets

- StrictMode errors
- Missing functions
- Null collector data handling
- Collector warnings
- Report generation
- Evidence manifest generation
- Pester failures
