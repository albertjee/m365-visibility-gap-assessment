function Normalize-PurviewProtection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawPurviewData
    )

    if ($null -eq $RawPurviewData) {
        $RawPurviewData = [pscustomobject]@{
            Labels = @()
            LabelPolicies = @()
            DlpPolicies = @()
            DlpRules = @()
        }
    }

    $Labels = @($RawPurviewData.Labels)
    $LabelPolicies = @($RawPurviewData.LabelPolicies)
    $DlpPolicies = @($RawPurviewData.DlpPolicies)
    $DlpRules = @($RawPurviewData.DlpRules)

    $LabelPolicyRows = foreach ($Policy in $LabelPolicies) {
        [pscustomobject]@{
            Name = [string]$Policy.Name
            Enabled = if ($null -ne $Policy.Enabled) { [bool]$Policy.Enabled } else { $true }
            Mode = [string]$Policy.Mode
            ExchangeLocation = (@($Policy.ExchangeLocation) -join ";")
            SharePointLocation = (@($Policy.SharePointLocation) -join ";")
            OneDriveLocation = (@($Policy.OneDriveLocation) -join ";")
            TeamsLocation = (@($Policy.TeamsLocation) -join ";")
            EvidenceFile = "output/raw/purview-protection.json"
        }
    }

    $DlpPolicyRows = foreach ($Policy in $DlpPolicies) {
        $PolicyRules = @($DlpRules | Where-Object { $_.Policy -eq $Policy.Name -or $_.ParentPolicyName -eq $Policy.Name })
        [pscustomobject]@{
            Name = [string]$Policy.Name
            Enabled = if ($null -ne $Policy.Enabled) { [bool]$Policy.Enabled } else { $true }
            Mode = [string]$Policy.Mode
            State = [string]$Policy.State
            ExchangeLocation = (@($Policy.ExchangeLocation) -join ";")
            SharePointLocation = (@($Policy.SharePointLocation) -join ";")
            OneDriveLocation = (@($Policy.OneDriveLocation) -join ";")
            TeamsLocation = (@($Policy.TeamsLocation) -join ";")
            RuleCount = $PolicyRules.Count
            AppearsSimulationOrTest = (([string]$Policy.Mode -match "test|simulation|audit") -or ([string]$Policy.State -match "test|simulation|audit"))
            EvidenceFile = "output/raw/purview-protection.json"
        }
    }

    $Output = [pscustomobject]@{
        LabelCount = $Labels.Count
        LabelPolicyCount = $LabelPolicies.Count
        EnabledLabelPolicyCount = @($LabelPolicyRows | Where-Object Enabled -eq $true).Count
        DlpPolicyCount = $DlpPolicies.Count
        EnabledDlpPolicyCount = @($DlpPolicyRows | Where-Object Enabled -eq $true).Count
        DlpRuleCount = $DlpRules.Count
        DlpPoliciesInSimulationOrTestCount = @($DlpPolicyRows | Where-Object AppearsSimulationOrTest -eq $true).Count
        LabelPolicyRows = @($LabelPolicyRows)
        DlpPolicyRows = @($DlpPolicyRows)
    }

    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.NormalizedPath "purview-protection.normalized.json")
    return $Output
}
