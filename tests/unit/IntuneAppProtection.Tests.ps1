Describe "Intune App Protection finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.intuneappprotection.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates high finding when no App Protection policies exist" {
        $Norm = [pscustomobject]@{
            PolicyCount=0; AssignedPolicyCount=0; IosPolicyCount=0; AndroidPolicyCount=0; PinRequiredPolicyCount=0; SaveAsBlockedPolicyCount=0
        }
        $Findings = Invoke-IntuneAppProtectionFindingRules -RunContext $RunContext -NormalizedAppProtection $Norm
        ($Findings | Where-Object FindingId -eq "MAM-001").Severity | Should -Be "High"
    }

    It "Creates visibility-only finding when App Protection policies are unassigned" {
        $Norm = [pscustomobject]@{
            PolicyCount=2; AssignedPolicyCount=0; IosPolicyCount=1; AndroidPolicyCount=1; PinRequiredPolicyCount=1; SaveAsBlockedPolicyCount=1
        }
        $Findings = Invoke-IntuneAppProtectionFindingRules -RunContext $RunContext -NormalizedAppProtection $Norm
        ($Findings | Where-Object FindingId -eq "MAM-002").Status | Should -Be "Visibility Only"
    }

    It "Creates medium finding when Save As is not blocked" {
        $Norm = [pscustomobject]@{
            PolicyCount=2; AssignedPolicyCount=2; IosPolicyCount=1; AndroidPolicyCount=1; PinRequiredPolicyCount=2; SaveAsBlockedPolicyCount=0
        }
        $Findings = Invoke-IntuneAppProtectionFindingRules -RunContext $RunContext -NormalizedAppProtection $Norm
        ($Findings | Where-Object FindingId -eq "MAM-006").Severity | Should -Be "Medium"
    }
}
