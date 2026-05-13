# Purview Data Protection and Audit Readiness — Rev 1.1 v0.8

## Purview Data Protection

Purpose: assess whether data protection controls are present, published, and enforcing.

Evidence:

```text
Get-Label
Get-LabelPolicy
Get-DlpCompliancePolicy
Get-DlpComplianceRule
```

Initial checks:

- Sensitivity labels exist
- Label policies exist
- Label policies are enabled
- DLP policies exist
- DLP policies are not in test/simulation-like mode
- DLP policies have normalized rules

Consultant notes:

- DLP in simulation mode blocks nothing.
- Labels that are not published protect nothing.
- Data protection controls need scope, enforcement, and operational ownership.

## Audit and Evidence Readiness

Purpose: assess whether the tenant can support investigation and defensible reporting.

Evidence:

```text
Search-UnifiedAuditLog
Get-AdminAuditLogConfig
Get-Mailbox | Select AuditEnabled
/auditLogs/signIns
/auditLogs/directoryAudits
```

Initial checks:

- Unified audit sample available
- Sign-in audit sample available
- Directory audit sample available
- Mailbox audit sample visible
- Admin audit config visible
- Mailbox audit disabled in sample

Consultant notes:

- If evidence expires before the investigation begins, the control story becomes unverifiable.
- The policy says what should happen. The sign-in log shows what did happen.
- Audit readiness is not the same as full forensic readiness.
