# Known Limitations — Rev 1.1 v1.0 RC1

## General

- This is a release candidate.
- Live tenant testing is required before client use.
- Some collectors require specific Microsoft 365 licensing.
- Some collectors require privileged read roles.
- API and cmdlet output shapes may vary.

## Conditional Access

- Policy coverage correlation is conservative.
- Complex include/exclude logic is not fully modeled.
- Authentication strength interpretation needs additional validation.

## MFA / Authentication Methods

- Uses registration evidence, not proof of enforcement.
- Registration data may not represent disabled/service accounts cleanly.

## Privileged Access

- PIM visibility depends on license and permission.
- Principal type enrichment is not fully implemented.

## Defender Phishing

- Policy scope interpretation is preliminary.
- Preset security policy handling should be expanded.

## Email Authentication

- SPF lookup-count analysis is not recursively complete.
- DMARC parsing handles common tags but not all edge cases.

## OAuth Consent

- High-risk scope list is initial and should be expanded.
- App owner correlation is not yet complete.

## Cross-Tenant Access

- Policy object shape may need tenant-by-tenant validation.
- Partner policy interpretation should be reviewed manually.

## Mailbox Persistence

- Collection may be slow in large tenants.
- Inbox rules are collected per mailbox.
- Executive mailbox correlation is heuristic.

## Intune

- Assignment targeting is summarized.
- CA correlation to compliance/MAM is not fully implemented.

## Purview

- DLP policy mode interpretation may vary.
- Label publication logic needs additional tenant validation.

## Audit Readiness

- This is a sample/availability check, not a full forensic export.

## Executive Scorecard

- Title-based discovery requires human validation.
- Risk scoring is heuristic and should not be presented as an objective actuarial score.
