Describe "Break-Glass finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.breakglass.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates finding when no break-glass accounts configured" {
        $Findings = Invoke-BreakGlassFindingRules -RunContext $RunContext -NormalizedBreakGlass @()
        $Findings[0].FindingId | Should -Be "BG-000"
    }

    It "Creates critical finding when break-glass account is not cloud-only" {
        $Accounts = @(
            [pscustomobject]@{
                ConfiguredUserPrincipalName="bg1@contoso.com"; Found=$true; IsCloudOnly=$false; HasPrivilegedRoleAssignment=$true; RecentSignInCount=0; EvidenceFile="x"; UserId="u1"
            },
            [pscustomobject]@{
                ConfiguredUserPrincipalName="bg2@contoso.com"; Found=$true; IsCloudOnly=$true; HasPrivilegedRoleAssignment=$true; RecentSignInCount=0; EvidenceFile="x"; UserId="u2"
            }
        )
        $Findings = Invoke-BreakGlassFindingRules -RunContext $RunContext -NormalizedBreakGlass $Accounts
        ($Findings | Where-Object FindingId -eq "BG-003").Severity | Should -Be "Critical"
    }

    It "Creates high finding when fewer than two break-glass accounts are configured" {
        $Accounts = @(
            [pscustomobject]@{
                ConfiguredUserPrincipalName="bg1@contoso.com"; Found=$true; IsCloudOnly=$true; HasPrivilegedRoleAssignment=$true; RecentSignInCount=0; EvidenceFile="x"; UserId="u1"
            }
        )
        $Findings = Invoke-BreakGlassFindingRules -RunContext $RunContext -NormalizedBreakGlass $Accounts
        ($Findings | Where-Object FindingId -eq "BG-001").Severity | Should -Be "High"
    }
}
