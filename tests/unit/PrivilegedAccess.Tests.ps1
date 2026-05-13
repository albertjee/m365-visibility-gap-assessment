Describe "Privileged Access finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.privilegedaccess.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates high finding for excessive Global Admins" {
        $Assignments = 1..6 | ForEach-Object {
            [pscustomobject]@{ IsGlobalAdmin=$true; IsCriticalRole=$true; RoleName="Global Administrator"; PrincipalId="u$_" }
        }
        $Norm = [pscustomobject]@{ ActiveAssignments=$Assignments; EligibleAssignments=@() }
        $Findings = Invoke-PrivilegedAccessFindingRules -RunContext $RunContext -NormalizedPrivilegedAccess $Norm
        ($Findings | Where-Object FindingId -eq "PRIV-001").Severity | Should -Be "High"
    }

    It "Creates informational finding when PIM eligibility is not visible" {
        $Norm = [pscustomobject]@{ ActiveAssignments=@(); EligibleAssignments=@() }
        $Findings = Invoke-PrivilegedAccessFindingRules -RunContext $RunContext -NormalizedPrivilegedAccess $Norm
        ($Findings | Where-Object FindingId -eq "PRIV-003").Status | Should -Be "Unknown"
    }
}
