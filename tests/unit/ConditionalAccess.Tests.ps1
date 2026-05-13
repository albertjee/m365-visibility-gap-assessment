# Pester tests for Conditional Access finding rules.
# These tests are intentionally offline and use normalized sample objects.

Describe "Conditional Access finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.conditionalaccess.ps1"

        $RunContext = [pscustomobject]@{
            AssessmentRunId = "TEST-RUN"
        }
    }

    It "Creates a Visibility Only finding for report-only CA policy" {
        $Policies = @(
            [pscustomobject]@{
                PolicyId = "policy-1"
                PolicyName = "Require MFA for All Users"
                State = "enabledForReportingButNotEnforced"
                SessionControlsPresent = $false
                ExclusionCount = 0
                UsesMfa = $true
                GrantControls = "mfa"
                ClientAppTypes = "all"
                EvidenceFile = "output/raw/conditional-access.json"
            }
        )

        $Findings = Invoke-ConditionalAccessFindingRules -RunContext $RunContext -NormalizedPolicies $Policies
        ($Findings | Where-Object FindingId -eq "CA-001").Status | Should -Be "Visibility Only"
    }

    It "Creates a Missing finding when no CA policies are supplied" {
        $Findings = Invoke-ConditionalAccessFindingRules -RunContext $RunContext -NormalizedPolicies @()
        $Findings[0].FindingId | Should -Be "CA-000"
        $Findings[0].Status | Should -Be "Missing"
    }

    It "Creates a Missing finding for disabled CA policy" {
        $Policies = @(
            [pscustomobject]@{
                PolicyId = "policy-2"
                PolicyName = "Old Policy"
                State = "disabled"
                SessionControlsPresent = $false
                ExclusionCount = 0
                UsesMfa = $false
                GrantControls = ""
                ClientAppTypes = ""
                EvidenceFile = "output/raw/conditional-access.json"
            }
        )

        $Findings = Invoke-ConditionalAccessFindingRules -RunContext $RunContext -NormalizedPolicies $Policies
        ($Findings | Where-Object FindingId -eq "CA-002").Status | Should -Be "Missing"
    }

    It "Creates a Bypass Exposure finding for broad exclusions" {
        $Policies = @(
            [pscustomobject]@{
                PolicyId = "policy-3"
                PolicyName = "Require MFA with Many Exclusions"
                State = "enabled"
                SessionControlsPresent = $true
                ExclusionCount = 7
                UsesMfa = $true
                GrantControls = "mfa"
                ClientAppTypes = "all"
                EvidenceFile = "output/raw/conditional-access.json"
            }
        )

        $Findings = Invoke-ConditionalAccessFindingRules -RunContext $RunContext -NormalizedPolicies $Policies
        ($Findings | Where-Object FindingId -eq "CA-004").Status | Should -Be "Bypass Exposure"
    }

    It "Creates a High finding when no enabled MFA policy is detected" {
        $Policies = @(
            [pscustomobject]@{
                PolicyId = "policy-4"
                PolicyName = "Block Legacy"
                State = "enabled"
                SessionControlsPresent = $true
                ExclusionCount = 0
                UsesMfa = $false
                GrantControls = "block"
                ClientAppTypes = "exchangeActiveSync;other"
                EvidenceFile = "output/raw/conditional-access.json"
            }
        )

        $Findings = Invoke-ConditionalAccessFindingRules -RunContext $RunContext -NormalizedPolicies $Policies
        ($Findings | Where-Object FindingId -eq "CA-010").Severity | Should -Be "High"
    }

    It "Does not create legacy auth missing finding when a block legacy policy exists" {
        $Policies = @(
            [pscustomobject]@{
                PolicyId = "policy-5"
                PolicyName = "Block Legacy"
                State = "enabled"
                SessionControlsPresent = $true
                ExclusionCount = 0
                UsesMfa = $false
                GrantControls = "block"
                ClientAppTypes = "exchangeActiveSync;other"
                EvidenceFile = "output/raw/conditional-access.json"
            }
        )

        $Findings = Invoke-ConditionalAccessFindingRules -RunContext $RunContext -NormalizedPolicies $Policies
        @($Findings | Where-Object FindingId -eq "CA-011").Count | Should -Be 0
    }
}
