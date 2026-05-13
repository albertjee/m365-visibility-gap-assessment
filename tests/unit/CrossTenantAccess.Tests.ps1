Describe "Cross-Tenant Access finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.crosstenantaccess.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates high finding for permissive outbound default" {
        $Norm = [pscustomobject]@{
            PartnerPolicyCount = 0
            InboundUsersAccessType = "allowed"
            OutboundUsersAccessType = "allowed"
            TrustsExternalMfa = $false
            TrustsExternalCompliantDevice = $false
            EvidenceFile = "output/raw/cross-tenant-access.json"
        }
        $Findings = Invoke-CrossTenantAccessFindingRules -RunContext $RunContext -NormalizedCrossTenantAccess $Norm
        ($Findings | Where-Object FindingId -eq "XTAP-001").Severity | Should -Be "High"
    }

    It "Creates medium finding when external MFA trust is enabled" {
        $Norm = [pscustomobject]@{
            PartnerPolicyCount = 1
            InboundUsersAccessType = "blocked"
            OutboundUsersAccessType = "blocked"
            TrustsExternalMfa = $true
            TrustsExternalCompliantDevice = $false
            EvidenceFile = "output/raw/cross-tenant-access.json"
        }
        $Findings = Invoke-CrossTenantAccessFindingRules -RunContext $RunContext -NormalizedCrossTenantAccess $Norm
        ($Findings | Where-Object FindingId -eq "XTAP-003").Severity | Should -Be "Medium"
    }

    It "Creates informational finding when no partner policies are detected" {
        $Norm = [pscustomobject]@{
            PartnerPolicyCount = 0
            InboundUsersAccessType = "blocked"
            OutboundUsersAccessType = "blocked"
            TrustsExternalMfa = $false
            TrustsExternalCompliantDevice = $false
            EvidenceFile = "output/raw/cross-tenant-access.json"
        }
        $Findings = Invoke-CrossTenantAccessFindingRules -RunContext $RunContext -NormalizedCrossTenantAccess $Norm
        ($Findings | Where-Object FindingId -eq "XTAP-005").Severity | Should -Be "Informational"
    }
}
