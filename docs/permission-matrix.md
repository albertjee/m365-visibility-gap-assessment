# Permission Matrix — Rev 1.1 v1.0 RC3

This matrix summarizes expected permissions and service dependencies.

## Microsoft Graph Scopes

| Domain | Likely Graph Scope(s) | Notes |
|---|---|---|
| Tenant metadata | Directory.Read.All | Organization, domains, subscribed SKUs |
| Conditional Access | Policy.Read.All | CA policies |
| Authentication methods | Reports.Read.All, Policy.Read.All | Registration details and auth method policy |
| Privileged access | RoleManagement.Read.Directory, Directory.Read.All | Role assignments and PIM visibility |
| Break-glass | User.Read.All, AuditLog.Read.All, RoleManagement.Read.Directory, Policy.Read.All | User lookup, sign-in sample, role correlation |
| OAuth consent | DelegatedPermissionGrant.Read.All, Application.Read.All, Directory.Read.All, Policy.Read.All | OAuth grants, service principals, apps, authorization policy |
| Cross-tenant access | Policy.Read.All | Cross-tenant access policy |
| Intune compliance | DeviceManagementConfiguration.Read.All, DeviceManagementManagedDevices.Read.All | Policies, assignments, managed devices |
| Intune App Protection | DeviceManagementApps.Read.All | Managed app policies and assignments |
| Audit readiness | AuditLog.Read.All | Sign-in and directory audit samples |
| Executive protection | User.Read.All, Group.Read.All, Directory.Read.All | Group members and title fallback |

## Exchange Online / Defender

Requires Exchange Online PowerShell access with read visibility to:

```text
Get-AntiPhishPolicy
Get-AntiPhishRule
Get-SafeLinksPolicy
Get-SafeLinksRule
Get-SafeAttachmentPolicy
Get-SafeAttachmentRule
Get-HostedContentFilterPolicy
Get-MalwareFilterPolicy
Get-TenantAllowBlockListItems
Get-AcceptedDomain
Get-DkimSigningConfig
Get-Mailbox
Get-InboxRule
Get-MailboxPermission
Get-RecipientPermission
Search-UnifiedAuditLog
Get-AdminAuditLogConfig
```

## Purview / Compliance

Requires Purview / IPPS read visibility to:

```text
Get-Label
Get-LabelPolicy
Get-DlpCompliancePolicy
Get-DlpComplianceRule
```

## Consultant Guidance

Do not assume a missing result means a control is healthy. The report should distinguish:

- control missing;
- control present but not enforced;
- control not licensed;
- control not visible due to permission;
- collection failed;
- not applicable.
