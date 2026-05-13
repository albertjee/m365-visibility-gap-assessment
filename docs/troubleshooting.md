# Troubleshooting — Rev 1.1 v1.0 RC3

## Problem: Microsoft.Graph module missing

Install:

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser
```

## Problem: ExchangeOnlineManagement module missing

Install:

```powershell
Install-Module ExchangeOnlineManagement -Scope CurrentUser
```

## Problem: Graph permission denied

Review consented scopes and operator directory role.

Common required scopes:

```text
Directory.Read.All
Policy.Read.All
Reports.Read.All
AuditLog.Read.All
RoleManagement.Read.Directory
Application.Read.All
DelegatedPermissionGrant.Read.All
DeviceManagementConfiguration.Read.All
DeviceManagementManagedDevices.Read.All
DeviceManagementApps.Read.All
```

## Problem: Exchange collector failures

Check:

```powershell
Connect-ExchangeOnline
Get-ConnectionInformation
```

Validate the account has appropriate Exchange/Defender read visibility.

## Problem: Purview collector failures

Check:

```powershell
Connect-IPPSSession
Get-Label
Get-DlpCompliancePolicy
```

Validate Purview role assignments.

## Problem: Mailbox run is slow

Set:

```json
"MailboxCollectionLimit": 25,
"CollectInboxRules": false
```

Then increase gradually.

## Problem: Report shows many Unknown findings

This usually means one of:

- collector skipped;
- missing permission;
- missing license;
- module unavailable;
- API/cmdlet returned no data;
- tenant does not use that workload.

## Problem: Executive scorecard looks incomplete

Validate:

```json
"ExecutiveGroupName": "Protected Executives"
```

Confirm the group exists and contains the right users.
