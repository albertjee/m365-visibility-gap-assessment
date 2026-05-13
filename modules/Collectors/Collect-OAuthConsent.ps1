function Collect-OAuthConsent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipGraphConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "OAuthConsent" `
        -RequiredPermissions @("DelegatedPermissionGrant.Read.All","Application.Read.All","Directory.Read.All","Policy.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        }
        else {
            $OauthGrants = Invoke-M365GraphPagedRequest `
                -Uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants" `
                -MaxRetries $Config.MaxGraphRetries `
                -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                -PilotCollectionLimit $Config.PilotCollectionLimit

            $ServicePrincipals = Invoke-M365GraphPagedRequest `
                -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$select=id,appId,displayName,appOwnerOrganizationId,verifiedPublisher,preferredSingleSignOnMode,servicePrincipalType,accountEnabled" `
                -MaxRetries $Config.MaxGraphRetries `
                -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                -PilotCollectionLimit $Config.PilotCollectionLimit

            $Applications = Invoke-M365GraphPagedRequest `
                -Uri "https://graph.microsoft.com/v1.0/applications?`$select=id,appId,displayName,signInAudience,verifiedPublisher,createdDateTime" `
                -MaxRetries $Config.MaxGraphRetries `
                -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                -PilotCollectionLimit $Config.PilotCollectionLimit

            $AuthorizationPolicy = $null
            try {
                $AuthorizationPolicy = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/policies/authorizationPolicy"
            }
            catch {
                $Result.Warnings += "Authorization policy could not be collected: $($_.Exception.Message)"
            }

            $Result.Data = [ordered]@{
                OAuth2PermissionGrants = $OauthGrants.Data
                ServicePrincipals = $ServicePrincipals.Data
                Applications = $Applications.Data
                AuthorizationPolicy = $AuthorizationPolicy
            }
            $Result.CollectorState = if ($OauthGrants.Partial -or $ServicePrincipals.Partial -or $Applications.Partial) { "Partial" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "OAuth consent collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "oauth-consent.json")
    return $Result
}
