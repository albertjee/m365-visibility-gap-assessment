# Live Pilot Checklist — Rev 1.1 v1.0 RC3

## Before Running

- Confirm written approval for read-only tenant assessment.
- Confirm whether raw evidence may be exported.
- Confirm operator account and role assignment.
- Confirm expected licensing: Entra ID, Defender, Intune, Purview.
- Confirm client tenant primary domain.
- Confirm break-glass UPNs.
- Confirm executive group name.
- Confirm mailbox collection limits.

## Local Validation

```powershell
.\tools\Validate-M365AssessmentConfig.ps1 -ConfigPath .\assessment.config.json
.\tools\Test-M365AssessmentSmoke.ps1
Invoke-Pester .\tests\unit
```

## First Live Run Recommendation

Start with identity-only:

```powershell
.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\configs\pilot.identity-only.config.json
```

Then phishing/BEC:

```powershell
.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\configs\pilot.phishing-bec.config.json
```

Then full pilot:

```powershell
.\Start-M365VisibilityGapAssessment.ps1 -ConfigPath .\configs\pilot.full.config.json
```

## After Running

Review:

```text
output/assessment.log
output/findings/findings.csv
output/findings/findings.json
output/reports/M365VisibilityGapAssessment.md
output/evidence/evidence-manifest.csv
```

## Before Client Delivery

- Review every Critical and High finding.
- Validate collector warnings.
- Remove or protect raw evidence.
- Validate executive scorecard assumptions.
- Confirm license and permission limitations.
- Mark findings requiring manual validation.
