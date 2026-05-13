Describe "Defender phishing finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.defenderphishing.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates high finding when no anti-phish policies exist" {
        $Norm = [pscustomobject]@{
            AntiPhishPolicyCount = 0
            SafeLinksPolicyCount = 1
            SafeAttachmentPolicyCount = 1
            UserImpersonationPolicyCount = 0
            TenantAllowBlockListItemCount = 0
            EvidenceFile = "output/raw/defender-phishing.json"
        }
        $Findings = Invoke-DefenderPhishingFindingRules -RunContext $RunContext -NormalizedDefenderPhishing $Norm
        ($Findings | Where-Object FindingId -eq "PHISH-001").Severity | Should -Be "High"
    }

    It "Creates high finding when no Safe Links policies exist" {
        $Norm = [pscustomobject]@{
            AntiPhishPolicyCount = 1
            SafeLinksPolicyCount = 0
            SafeAttachmentPolicyCount = 1
            UserImpersonationPolicyCount = 1
            TenantAllowBlockListItemCount = 0
            EvidenceFile = "output/raw/defender-phishing.json"
        }
        $Findings = Invoke-DefenderPhishingFindingRules -RunContext $RunContext -NormalizedDefenderPhishing $Norm
        ($Findings | Where-Object FindingId -eq "PHISH-003").Severity | Should -Be "High"
    }

    It "Creates informational finding for allow/block list entries" {
        $Norm = [pscustomobject]@{
            AntiPhishPolicyCount = 1
            SafeLinksPolicyCount = 1
            SafeAttachmentPolicyCount = 1
            UserImpersonationPolicyCount = 1
            TenantAllowBlockListItemCount = 3
            EvidenceFile = "output/raw/defender-phishing.json"
        }
        $Findings = Invoke-DefenderPhishingFindingRules -RunContext $RunContext -NormalizedDefenderPhishing $Norm
        ($Findings | Where-Object FindingId -eq "PHISH-005").Severity | Should -Be "Informational"
    }
}
