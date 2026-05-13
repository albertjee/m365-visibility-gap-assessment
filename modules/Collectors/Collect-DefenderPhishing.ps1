function Collect-DefenderPhishing {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipExchangeConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "DefenderPhishing" `
        -RequiredPermissions @("Exchange Online read permissions")

    try {
        if ($SkipExchangeConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because Exchange connection was skipped."
        }
        else {
            $AntiPhishPolicies = @()
            $AntiPhishRules = @()
            $SafeLinksPolicies = @()
            $SafeLinksRules = @()
            $SafeAttachmentPolicies = @()
            $SafeAttachmentRules = @()
            $HostedContentFilterPolicies = @()
            $MalwareFilterPolicies = @()
            $TenantAllowBlockListItems = @()

            try { $AntiPhishPolicies = @(Get-AntiPhishPolicy) } catch { $Result.Warnings += "Get-AntiPhishPolicy failed: $($_.Exception.Message)" }
            try { $AntiPhishRules = @(Get-AntiPhishRule) } catch { $Result.Warnings += "Get-AntiPhishRule failed: $($_.Exception.Message)" }
            try { $SafeLinksPolicies = @(Get-SafeLinksPolicy) } catch { $Result.Warnings += "Get-SafeLinksPolicy failed: $($_.Exception.Message)" }
            try { $SafeLinksRules = @(Get-SafeLinksRule) } catch { $Result.Warnings += "Get-SafeLinksRule failed: $($_.Exception.Message)" }
            try { $SafeAttachmentPolicies = @(Get-SafeAttachmentPolicy) } catch { $Result.Warnings += "Get-SafeAttachmentPolicy failed: $($_.Exception.Message)" }
            try { $SafeAttachmentRules = @(Get-SafeAttachmentRule) } catch { $Result.Warnings += "Get-SafeAttachmentRule failed: $($_.Exception.Message)" }
            try { $HostedContentFilterPolicies = @(Get-HostedContentFilterPolicy) } catch { $Result.Warnings += "Get-HostedContentFilterPolicy failed: $($_.Exception.Message)" }
            try { $MalwareFilterPolicies = @(Get-MalwareFilterPolicy) } catch { $Result.Warnings += "Get-MalwareFilterPolicy failed: $($_.Exception.Message)" }
            try { $TenantAllowBlockListItems = @(Get-TenantAllowBlockListItems) } catch { $Result.Warnings += "Get-TenantAllowBlockListItems failed: $($_.Exception.Message)" }

            $Result.Data = [ordered]@{
                AntiPhishPolicies = $AntiPhishPolicies
                AntiPhishRules = $AntiPhishRules
                SafeLinksPolicies = $SafeLinksPolicies
                SafeLinksRules = $SafeLinksRules
                SafeAttachmentPolicies = $SafeAttachmentPolicies
                SafeAttachmentRules = $SafeAttachmentRules
                HostedContentFilterPolicies = $HostedContentFilterPolicies
                MalwareFilterPolicies = $MalwareFilterPolicies
                TenantAllowBlockListItems = $TenantAllowBlockListItems
            }

            $Result.CollectorState = if ($Result.Warnings.Count -gt 0) { "CompletedWithWarnings" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Defender phishing collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "defender-phishing.json")
    return $Result
}
