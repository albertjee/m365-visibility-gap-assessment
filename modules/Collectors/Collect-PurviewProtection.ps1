function Collect-PurviewProtection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipPurviewConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "PurviewProtection" `
        -RequiredPermissions @("Purview / Compliance read permissions")

    try {
        if ($SkipPurviewConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because Purview connection was skipped."
        }
        else {
            $Labels = @()
            $LabelPolicies = @()
            $DlpPolicies = @()
            $DlpRules = @()

            try { $Labels = @(Get-Label) } catch { $Result.Warnings += "Get-Label failed: $($_.Exception.Message)" }
            try { $LabelPolicies = @(Get-LabelPolicy) } catch { $Result.Warnings += "Get-LabelPolicy failed: $($_.Exception.Message)" }
            try { $DlpPolicies = @(Get-DlpCompliancePolicy) } catch { $Result.Warnings += "Get-DlpCompliancePolicy failed: $($_.Exception.Message)" }
            try { $DlpRules = @(Get-DlpComplianceRule) } catch { $Result.Warnings += "Get-DlpComplianceRule failed: $($_.Exception.Message)" }

            $Result.Data = [ordered]@{
                Labels = $Labels
                LabelPolicies = $LabelPolicies
                DlpPolicies = $DlpPolicies
                DlpRules = $DlpRules
            }

            $Result.CollectorState = if ($Result.Warnings.Count -gt 0) { "CompletedWithWarnings" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Purview protection collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "purview-protection.json")
    return $Result
}
