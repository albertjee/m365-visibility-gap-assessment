# OAuth Consent and Cross-Tenant Access — Rev 1.1 v0.5

## OAuth Consent / Enterprise App Exposure

Purpose: identify consent-phishing and delegated app access exposure.

Evidence:

```text
/oauth2PermissionGrants
/servicePrincipals
/applications
/policies/authorizationPolicy
```

Initial high-risk delegated scopes:

```text
Mail.Read
Mail.ReadWrite
Mail.Send
Files.Read.All
Files.ReadWrite.All
Sites.Read.All
Sites.ReadWrite.All
Directory.Read.All
Directory.ReadWrite.All
User.Read.All
Group.Read.All
Group.ReadWrite.All
offline_access
```

Consultant note:

> OAuth consent is where phishing becomes durable access.

## Cross-Tenant Access Policies

Purpose: assess inbound and outbound Entra cross-tenant trust posture.

Evidence:

```text
/policies/crossTenantAccessPolicy
/policies/crossTenantAccessPolicy/default
/policies/crossTenantAccessPolicy/partners
```

Consultant notes:

- Guest access is not the perimeter anymore. Cross-tenant trust is.
- Outbound access is a data-exfiltration path when unmanaged.
- Trusting another tenant’s MFA or device compliance is an architectural decision, not a checkbox.
