function Collect-CrossTenantAccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipGraphConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "CrossTenantAccess" `
        -RequiredPermissions @("Policy.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        }
        else {
            $Policy = $null
            $DefaultPolicy = $null
            $Partners = @()

            try { $Policy = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy" }
            catch { $Result.Warnings += "Cross-tenant access base policy failed: $($_.Exception.Message)" }

            try { $DefaultPolicy = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/default" }
            catch { $Result.Warnings += "Cross-tenant default policy failed: $($_.Exception.Message)" }

            try {
                $PartnerResult = Invoke-M365GraphPagedRequest `
                    -Uri "https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/partners" `
                    -MaxRetries $Config.MaxGraphRetries `
                    -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                    -PilotCollectionLimit $Config.PilotCollectionLimit
                $Partners = $PartnerResult.Data
            }
            catch {
                $Result.Warnings += "Cross-tenant partner policies failed: $($_.Exception.Message)"
            }

            $Result.Data = [ordered]@{
                Policy = $Policy
                DefaultPolicy = $DefaultPolicy
                PartnerPolicies = $Partners
            }
            $Result.CollectorState = if ($Result.Warnings.Count -gt 0) { "CompletedWithWarnings" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Cross-tenant access collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "cross-tenant-access.json")
    return $Result
}
