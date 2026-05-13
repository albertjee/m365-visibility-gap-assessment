# Microsoft 365 Visibility Gap Assessment Tool — Rev 1.1 v1.0 RC4

A read-only PowerShell + Microsoft Graph / Exchange Online / Purview assessment framework for producing consultant-ready Microsoft 365 visibility-gap reports.

## Release State

**Rev 1.1 v1.0 RC4** is a release-candidate stabilization build. It consolidates v0.1 through v0.9 and focuses on safer execution, clearer usage, smoke testing, and release packaging.

## What This Tool Assesses

- Tenant metadata and license capability
- Conditional Access posture
- MFA / authentication method readiness
- Privileged access and PIM visibility
- Break-glass account resilience
- Defender for Office 365 phishing controls
- SPF / DKIM / DMARC email authentication
- OAuth consent and enterprise app exposure
- Cross-Tenant Access Policy posture
- Mailbox persistence / BEC indicators
- Intune compliance
- Intune App Protection / MAM
- Purview DLP and sensitivity labels
- Audit and evidence readiness
- Executive protection correlation and scorecard

## Core Thesis

> The tool separates Microsoft 365 security features that exist from security controls that are actually enforced, scoped, monitored, and evidenced.

## Safety

This tool is read-only by design. It performs no remediation and makes no tenant changes.

## Quick Start

```powershell
Copy-Item .\assessment.config.example.json .\assessment.config.json
notepad .\assessment.config.json

.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\assessment.config.json
```

## Offline Smoke Test

Run the smoke test without connecting to a tenant:

```powershell
.\tools\Test-M365AssessmentSmoke.ps1
```

This validates that the main script can run in skip-connect mode, create output folders, generate findings, and produce a Markdown report.

## Pester Tests

```powershell
Invoke-Pester .\tests\unit
```

## Important Configuration Notes

Set these values before live use:

```json
{
  "ClientName": "Client or Tenant Name",
  "TenantPrimaryDomain": "contoso.com",
  "ExecutiveGroupName": "Protected Executives",
  "BreakGlassUserPrincipalNames": [
    "breakglass1@contoso.com",
    "breakglass2@contoso.com"
  ]
}
```

## Output

The tool writes to:

```text
output/raw/
output/normalized/
output/findings/
output/evidence/
output/reports/
```

Primary report:

```text
output/reports/M365VisibilityGapAssessment.md
```

Executive scorecard:

```text
output/reports/executive-scorecard.json
```

Evidence manifest:

```text
output/evidence/evidence-manifest.csv
```

## Known Limitations

- This is a release candidate, not a fully tenant-validated production release.
- Several collectors require live Microsoft 365 tenant validation across different licenses and workloads.
- Some APIs and cmdlets may require additional permissions depending on tenant configuration.
- Executive scorecard correlation is heuristic and requires consultant review.
- Conditional Access coverage interpretation is intentionally conservative.
- SPF lookup-count analysis is not yet a full recursive SPF flattening engine.
- Mailbox and inbox-rule collection can be slow in large tenants.
- The tool should not be used as an unattended remediation engine.

## Recommended First Live Run

For a first tenant run, disable expensive collectors if needed:

```json
{
  "MailboxCollectionLimit": 25,
  "CollectInboxRules": true,
  "PilotCollectionLimit": 100
}
```

Then increase scope after validating permissions, performance, and output quality.


## RC4 QA Hardening

RC4 adds safer null/skip handling across normalizers so skipped collectors do not break report generation during offline smoke testing or partial-scope runs.


## RC4 Pilot-Readiness Additions

RC4 adds operator guardrails for the first real tenant pilot:

- configuration validator script;
- pilot profile configs;
- permission matrix;
- live pilot checklist;
- pilot runbook;
- first-run troubleshooting guide.

Recommended pilot sequence:

```powershell
.\tools\Validate-M365AssessmentConfig.ps1 -ConfigPath .\assessment.config.json
.\tools\Test-M365AssessmentSmoke.ps1
Invoke-Pester .\tests\unit
.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\configs\pilot.identity-only.config.json
```


## RC4 Repo-Readiness Additions

RC4 adds validation automation and GitHub-ready project hygiene:

- GitHub Actions Pester validation workflow;
- local all-validation runner;
- pilot results template;
- bug report and pilot finding issue templates;
- pull request checklist;
- CodeQL workflow placeholder;
- repository handoff checklist.

Recommended local validation:

```powershell
.\tools\Invoke-M365AssessmentLocalValidation.ps1
```
