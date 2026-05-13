# Release Notes — Rev 1.1 v1.0 RC1

## Release Intent

This is the first release-candidate package for the Microsoft 365 Visibility Gap Assessment Tool.

It is intended for:

- code review;
- local smoke testing;
- design validation;
- early live-tenant pilot testing by an experienced Microsoft 365 architect.

It is not yet a fully production-validated commercial tool.

## What Is Included

- Read-only assessment runner
- Microsoft Graph connection
- Exchange Online connection
- Purview / IPPS connection
- Modular collectors
- Normalizers
- Finding rules
- Markdown report generation
- Findings CSV/JSON export
- Evidence manifest generation
- Executive scorecard export
- Pester unit tests
- Offline smoke-test script

## Major Assessment Domains

- Conditional Access
- MFA / authentication methods
- Privileged access
- Break-glass readiness
- Defender phishing controls
- SPF / DKIM / DMARC
- OAuth consent
- Cross-tenant access
- Mailbox persistence / BEC
- Intune compliance
- Intune App Protection / MAM
- Purview DLP and labels
- Audit readiness
- Executive protection correlation

## Known Risks

- Live tenant behavior has not been validated across broad tenant types.
- Some Graph beta endpoints may change.
- Exchange and Purview cmdlets vary by role, license, and tenant configuration.
- Some normalizers use conservative heuristics that require consultant review.
- Large tenants may require tighter batching and streaming.

## Recommended Pilot

1. Run `tools\Test-M365AssessmentSmoke.ps1`.
2. Run Pester tests.
3. Configure a limited tenant run with `PilotCollectionLimit`.
4. Validate permissions and raw evidence.
5. Review generated findings for false positives.
6. Expand collectors gradually.
