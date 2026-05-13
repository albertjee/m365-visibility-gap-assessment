function Normalize-DefenderPhishing {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawDefenderData
    )

    if ($null -eq $RawDefenderData) {
        $RawDefenderData = [pscustomobject]@{
            AntiPhishPolicies = @()
            AntiPhishRules = @()
            SafeLinksPolicies = @()
            SafeLinksRules = @()
            SafeAttachmentPolicies = @()
            SafeAttachmentRules = @()
            TenantAllowBlockListItems = @()
        }
    }

    $AntiPhish = @($RawDefenderData.AntiPhishPolicies)
    $SafeLinks = @($RawDefenderData.SafeLinksPolicies)
    $SafeAttachments = @($RawDefenderData.SafeAttachmentPolicies)
    $AllowBlock = @($RawDefenderData.TenantAllowBlockListItems)

    $UserImpersonationPolicies = @($AntiPhish | Where-Object {
        ($_.EnableTargetedUserProtection -eq $true) -or
        ($_.TargetedUsersToProtect -and @($_.TargetedUsersToProtect).Count -gt 0)
    })

    $DomainImpersonationPolicies = @($AntiPhish | Where-Object {
        ($_.EnableTargetedDomainsProtection -eq $true) -or
        ($_.TargetedDomainsToProtect -and @($_.TargetedDomainsToProtect).Count -gt 0)
    })

    $Rows = [pscustomobject]@{
        AntiPhishPolicyCount = $AntiPhish.Count
        AntiPhishRuleCount = @($RawDefenderData.AntiPhishRules).Count
        SafeLinksPolicyCount = $SafeLinks.Count
        SafeLinksRuleCount = @($RawDefenderData.SafeLinksRules).Count
        SafeAttachmentPolicyCount = $SafeAttachments.Count
        SafeAttachmentRuleCount = @($RawDefenderData.SafeAttachmentRules).Count
        UserImpersonationPolicyCount = $UserImpersonationPolicies.Count
        DomainImpersonationPolicyCount = $DomainImpersonationPolicies.Count
        TenantAllowBlockListItemCount = $AllowBlock.Count
        EvidenceFile = "output/raw/defender-phishing.json"
    }

    Export-JsonSafe -InputObject $Rows -Path (Join-Path $RunContext.NormalizedPath "defender-phishing.normalized.json")
    return $Rows
}
