Describe "Executive protection finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.executiveprotection.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates high finding when no executives are discovered" {
        $Norm = [pscustomobject]@{
            ExecutiveGroupName = "Protected Executives"
            ExecutiveGroupFound = $true
            ExecutiveCount = 0
            HighRiskExecutiveCount = 0
            PartialExecutiveCount = 0
            ScoreRows = @()
        }
        $Findings = Invoke-ExecutiveProtectionFindingRules -RunContext $RunContext -NormalizedExecutiveProtection $Norm
        ($Findings | Where-Object FindingId -eq "EXEC-002").Severity | Should -Be "High"
    }

    It "Creates critical finding when executive mailbox forwarding exists" {
        $Norm = [pscustomobject]@{
            ExecutiveGroupName = "Protected Executives"
            ExecutiveGroupFound = $true
            ExecutiveCount = 1
            HighRiskExecutiveCount = 1
            PartialExecutiveCount = 0
            ScoreRows = @(
                [pscustomobject]@{
                    IsMfaCapable=$true
                    HasWeakAuthMethod=$false
                    ExternalMailboxForwarding=$true
                    ExternalInboxForwardingRuleCount=0
                    HighRiskOAuthGrantCount=0
                    AllUserCAPolicyCount=1
                }
            )
        }
        $Findings = Invoke-ExecutiveProtectionFindingRules -RunContext $RunContext -NormalizedExecutiveProtection $Norm
        ($Findings | Where-Object FindingId -eq "EXEC-005").Severity | Should -Be "Critical"
    }

    It "Creates high finding when executive has high-risk OAuth grants" {
        $Norm = [pscustomobject]@{
            ExecutiveGroupName = "Protected Executives"
            ExecutiveGroupFound = $true
            ExecutiveCount = 1
            HighRiskExecutiveCount = 1
            PartialExecutiveCount = 0
            ScoreRows = @(
                [pscustomobject]@{
                    IsMfaCapable=$true
                    HasWeakAuthMethod=$false
                    ExternalMailboxForwarding=$false
                    ExternalInboxForwardingRuleCount=0
                    HighRiskOAuthGrantCount=2
                    AllUserCAPolicyCount=1
                }
            )
        }
        $Findings = Invoke-ExecutiveProtectionFindingRules -RunContext $RunContext -NormalizedExecutiveProtection $Norm
        ($Findings | Where-Object FindingId -eq "EXEC-006").Severity | Should -Be "High"
    }
}
