# Pilot Runbook — Rev 1.1 v1.0 RC3

## Phase 1 — Offline Validation

```powershell
.\tools\Clear-M365AssessmentOutput.ps1 -Confirm:$false
.\tools\Test-M365AssessmentSmoke.ps1
Invoke-Pester .\tests\unit
```

Expected outputs:

```text
output/reports/M365VisibilityGapAssessment.md
output/findings/findings.json
output/findings/findings.csv
output/evidence/evidence-manifest.csv
```

## Phase 2 — Identity Pilot

```powershell
.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\configs\pilot.identity-only.config.json
```

Review:

- Conditional Access findings
- MFA findings
- Privileged access findings
- Break-glass findings
- OAuth findings
- Cross-tenant findings
- Executive scorecard

## Phase 3 — Phishing / BEC Pilot

```powershell
.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\configs\pilot.phishing-bec.config.json
```

Review:

- Defender phishing controls
- SPF/DKIM/DMARC findings
- Mailbox forwarding
- Inbox rules
- SendAs / FullAccess
- Executive mailbox exposure

## Phase 4 — Full Pilot

```powershell
.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\configs\pilot.full.config.json
```

Review:

- Intune compliance
- MAM / App Protection
- Purview DLP / labels
- Audit readiness
- Cross-domain executive exposure

## Phase 5 — Consultant Review

Classify each finding:

```text
Valid
False positive
Needs manual validation
Permission limited
License limited
Not applicable
```

## Phase 6 — Client-Ready Report Preparation

Do not deliver raw evidence casually. Treat `output/raw` as sensitive.
