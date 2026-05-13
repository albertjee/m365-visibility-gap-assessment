Describe "Intune compliance finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.intunecompliance.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates high finding when no compliance policies exist" {
        $Norm = [pscustomobject]@{
            PolicyCount=0; AssignedPolicyCount=0; ManagedDeviceCount=10; NonCompliantDeviceCount=0; UnknownComplianceDeviceCount=0
        }
        $Findings = Invoke-IntuneComplianceFindingRules -RunContext $RunContext -NormalizedIntuneCompliance $Norm
        ($Findings | Where-Object FindingId -eq "INTUNE-001").Severity | Should -Be "High"
    }

    It "Creates visibility-only finding when policies are unassigned" {
        $Norm = [pscustomobject]@{
            PolicyCount=2; AssignedPolicyCount=0; ManagedDeviceCount=10; NonCompliantDeviceCount=0; UnknownComplianceDeviceCount=0
        }
        $Findings = Invoke-IntuneComplianceFindingRules -RunContext $RunContext -NormalizedIntuneCompliance $Norm
        ($Findings | Where-Object FindingId -eq "INTUNE-002").Status | Should -Be "Visibility Only"
    }

    It "Creates medium finding when noncompliant devices exist" {
        $Norm = [pscustomobject]@{
            PolicyCount=2; AssignedPolicyCount=2; ManagedDeviceCount=10; NonCompliantDeviceCount=3; UnknownComplianceDeviceCount=0
        }
        $Findings = Invoke-IntuneComplianceFindingRules -RunContext $RunContext -NormalizedIntuneCompliance $Norm
        ($Findings | Where-Object FindingId -eq "INTUNE-004").Severity | Should -Be "Medium"
    }
}
