function Normalize-OAuthConsent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawOAuthData
    )

    if ($null -eq $RawOAuthData) {
        $RawOAuthData = [pscustomobject]@{
            OAuth2PermissionGrants = @()
            ServicePrincipals = @()
            Applications = @()
            AuthorizationPolicy = $null
        }
    }

    $HighRiskScopes = @(
        "Mail.Read","Mail.ReadWrite","Mail.Send",
        "Files.Read.All","Files.ReadWrite.All","Sites.Read.All","Sites.ReadWrite.All",
        "Directory.Read.All","Directory.ReadWrite.All",
        "User.Read.All","Group.Read.All","Group.ReadWrite.All",
        "offline_access"
    )

    $ServicePrincipalById = @{}
    foreach ($Sp in @($RawOAuthData.ServicePrincipals)) {
        $ServicePrincipalById[[string]$Sp.id] = $Sp
    }

    $GrantRows = @()
    foreach ($Grant in @($RawOAuthData.OAuth2PermissionGrants)) {
        $Scopes = @(([string]$Grant.scope) -split "\s+" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $HighRisk = @($Scopes | Where-Object { $HighRiskScopes -contains $_ })
        $ClientSp = $ServicePrincipalById[[string]$Grant.clientId]
        $Publisher = if ($ClientSp -and $ClientSp.verifiedPublisher) { $ClientSp.verifiedPublisher.displayName } else { "" }

        $GrantRows += [pscustomobject]@{
            GrantId = $Grant.id
            ClientId = $Grant.clientId
            ClientDisplayName = if ($ClientSp) { $ClientSp.displayName } else { "" }
            ConsentType = $Grant.consentType
            PrincipalId = $Grant.principalId
            ResourceId = $Grant.resourceId
            Scope = $Grant.scope
            ScopeCount = $Scopes.Count
            HighRiskScopes = ($HighRisk -join ";")
            HighRiskScopeCount = $HighRisk.Count
            HasOfflineAccess = ($Scopes -contains "offline_access")
            VerifiedPublisher = $Publisher
            IsPublisherVerified = -not [string]::IsNullOrWhiteSpace($Publisher)
            EvidenceFile = "output/raw/oauth-consent.json"
        }
    }

    $AppRows = @()
    foreach ($Sp in @($RawOAuthData.ServicePrincipals)) {
        $AppRows += [pscustomobject]@{
            ServicePrincipalId = $Sp.id
            AppId = $Sp.appId
            DisplayName = $Sp.displayName
            ServicePrincipalType = $Sp.servicePrincipalType
            AccountEnabled = $Sp.accountEnabled
            VerifiedPublisher = if ($Sp.verifiedPublisher) { $Sp.verifiedPublisher.displayName } else { "" }
            IsPublisherVerified = if ($Sp.verifiedPublisher -and $Sp.verifiedPublisher.displayName) { $true } else { $false }
            EvidenceFile = "output/raw/oauth-consent.json"
        }
    }

    $PermissionGrantPolicyIdsAssignedToDefaultUserRole = @()
    try {
        if ($RawOAuthData.AuthorizationPolicy) {
            $PermissionGrantPolicyIdsAssignedToDefaultUserRole = @($RawOAuthData.AuthorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned)
        }
    } catch {}

    $Output = [pscustomobject]@{
        OAuthGrantRows = @($GrantRows)
        ServicePrincipalRows = @($AppRows)
        PermissionGrantPolicyIdsAssignedToDefaultUserRole = @($PermissionGrantPolicyIdsAssignedToDefaultUserRole)
        UserConsentAppearsAllowed = (@($PermissionGrantPolicyIdsAssignedToDefaultUserRole).Count -gt 0)
    }

    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.NormalizedPath "oauth-consent.normalized.json")
    return $Output
}
