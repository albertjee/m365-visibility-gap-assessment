# Pilot Results Template

## Pilot Metadata

| Field | Value |
|---|---|
| Client / Tenant | |
| Date | |
| Tool Version | |
| Pilot Profile | Identity-only / Phishing-BEC / Full |
| Operator | |
| Tenant Size | |
| Licensing Observed | |
| Raw Evidence Export Approved? | Yes / No |

## Validation Commands Run

```powershell
.\tools\Validate-M365AssessmentConfig.ps1 -ConfigPath .\assessment.config.json
.\tools\Test-M365AssessmentSmoke.ps1
Invoke-Pester .\tests\unit
```

## Assessment Command Run

```powershell
.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\configs\pilot.identity-only.config.json
```

## Output Files Reviewed

- [ ] `output/assessment.log`
- [ ] `output/findings/findings.csv`
- [ ] `output/findings/findings.json`
- [ ] `output/reports/M365VisibilityGapAssessment.md`
- [ ] `output/reports/executive-scorecard.json`
- [ ] `output/evidence/evidence-manifest.csv`

## Collector Status Summary

| Collector | Status | Notes |
|---|---|---|
| Tenant Metadata | | |
| Conditional Access | | |
| Authentication Methods | | |
| Privileged Access | | |
| Break-Glass | | |
| Defender Phishing | | |
| Email Authentication | | |
| OAuth Consent | | |
| Cross-Tenant Access | | |
| Mailbox Persistence | | |
| Intune Compliance | | |
| Intune App Protection | | |
| Purview Protection | | |
| Audit Readiness | | |
| Executive Protection | | |

## Finding Validation Summary

| Finding ID | Classification | Notes |
|---|---|---|
| | Valid / False Positive / Needs Manual Validation / Permission Limited / License Limited / Not Applicable | |

## Top Valid Findings

1.
2.
3.
4.
5.

## False Positives / Tuning Required

1.
2.
3.

## Permission / License Limitations

1.
2.
3.

## Report Wording Changes Needed

1.
2.
3.

## Go / No-Go Recommendation

- [ ] Ready for next pilot
- [ ] Needs fixes before next pilot
- [ ] Needs architectural change

## Notes

Add notes here.
