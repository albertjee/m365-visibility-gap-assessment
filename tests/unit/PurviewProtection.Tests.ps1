Describe "Purview protection finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.purviewprotection.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates medium finding when no labels exist" {
        $Norm = [pscustomobject]@{
            LabelCount=0; LabelPolicyCount=1; EnabledLabelPolicyCount=1; DlpPolicyCount=1; EnabledDlpPolicyCount=1; DlpPoliciesInSimulationOrTestCount=0; DlpPolicyRows=@()
        }
        $Findings = Invoke-PurviewProtectionFindingRules -RunContext $RunContext -NormalizedPurviewProtection $Norm
        ($Findings | Where-Object FindingId -eq "PURVIEW-001").Severity | Should -Be "Medium"
    }

    It "Creates visibility-only finding for DLP simulation mode" {
        $Norm = [pscustomobject]@{
            LabelCount=2; LabelPolicyCount=1; EnabledLabelPolicyCount=1; DlpPolicyCount=1; EnabledDlpPolicyCount=1; DlpPoliciesInSimulationOrTestCount=1; DlpPolicyRows=@()
        }
        $Findings = Invoke-PurviewProtectionFindingRules -RunContext $RunContext -NormalizedPurviewProtection $Norm
        ($Findings | Where-Object FindingId -eq "PURVIEW-005").Status | Should -Be "Visibility Only"
    }

    It "Creates high finding when no DLP policies exist" {
        $Norm = [pscustomobject]@{
            LabelCount=2; LabelPolicyCount=1; EnabledLabelPolicyCount=1; DlpPolicyCount=0; EnabledDlpPolicyCount=0; DlpPoliciesInSimulationOrTestCount=0; DlpPolicyRows=@()
        }
        $Findings = Invoke-PurviewProtectionFindingRules -RunContext $RunContext -NormalizedPurviewProtection $Norm
        ($Findings | Where-Object FindingId -eq "PURVIEW-004").Severity | Should -Be "High"
    }
}
