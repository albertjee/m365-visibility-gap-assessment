# Phishing and Email Authentication Collectors — Rev 1.1 v0.4

## Defender Phishing Controls

Purpose: assess Defender for Office 365 phishing-related policy posture.

Evidence:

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
```

## Email Authentication

Purpose: assess SPF, DKIM, and DMARC for accepted domains.

Evidence:

```text
Get-AcceptedDomain
Get-DkimSigningConfig
Resolve-DnsName TXT <domain>
Resolve-DnsName TXT _dmarc.<domain>
Resolve-DnsName CNAME selector1._domainkey.<domain>
Resolve-DnsName CNAME selector2._domainkey.<domain>
```

## Consultant Notes

- DMARC at `p=none` rejects nothing.
- Safe Links protects scoped users, not the tenant in theory.
- Executive impersonation protection should be explicit, not assumed.
- SPF/DKIM/DMARC are necessary but not sufficient for phishing defense.
