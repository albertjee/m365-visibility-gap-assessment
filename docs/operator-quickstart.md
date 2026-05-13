# Operator Quick Start

## 1. Prepare Environment

Install required modules:

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser
Install-Module ExchangeOnlineManagement -Scope CurrentUser
```

Optional:

```powershell
Install-Module Pester -Scope CurrentUser
```

## 2. Create Config

```powershell
Copy-Item .\assessment.config.example.json .\assessment.config.json
notepad .\assessment.config.json
```

Update:

- `ClientName`
- `TenantPrimaryDomain`
- `ExecutiveGroupName`
- `BreakGlassUserPrincipalNames`
- collection limits if needed

## 3. Run Offline Smoke Test

```powershell
.\tools\Test-M365AssessmentSmoke.ps1
```

## 4. Run Live Assessment

```powershell
.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\assessment.config.json
```

## 5. Review Outputs

```text
output/reports/M365VisibilityGapAssessment.md
output/findings/findings.csv
output/findings/findings.json
output/evidence/evidence-manifest.csv
```

## 6. Before Client Delivery

Review:

- collector failures;
- missing permissions;
- license limitations;
- false positives;
- executive scorecard assumptions;
- raw evidence sensitivity.

Do not deliver raw evidence unless the client understands the sensitivity.
