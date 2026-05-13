Describe "Audit readiness finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.auditreadiness.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates medium finding when unified audit sample is empty" {
        $Norm = [pscustomobject]@{
            UnifiedAuditSampleCount=0; SignInSampleCount=1; DirectoryAuditSampleCount=1; MailboxAuditSampleCount=1; MailboxAuditDisabledCount=0; AdminAuditConfigVisible=$true; EvidenceFile="x"
        }
        $Findings = Invoke-AuditReadinessFindingRules -RunContext $RunContext -NormalizedAuditReadiness $Norm
        ($Findings | Where-Object FindingId -eq "AUDIT-001").Severity | Should -Be "Medium"
    }

    It "Creates medium finding when sign-in sample is empty" {
        $Norm = [pscustomobject]@{
            UnifiedAuditSampleCount=1; SignInSampleCount=0; DirectoryAuditSampleCount=1; MailboxAuditSampleCount=1; MailboxAuditDisabledCount=0; AdminAuditConfigVisible=$true; EvidenceFile="x"
        }
        $Findings = Invoke-AuditReadinessFindingRules -RunContext $RunContext -NormalizedAuditReadiness $Norm
        ($Findings | Where-Object FindingId -eq "AUDIT-002").Severity | Should -Be "Medium"
    }

    It "Creates medium finding when mailbox audit is disabled in sample" {
        $Norm = [pscustomobject]@{
            UnifiedAuditSampleCount=1; SignInSampleCount=1; DirectoryAuditSampleCount=1; MailboxAuditSampleCount=5; MailboxAuditDisabledCount=2; AdminAuditConfigVisible=$true; EvidenceFile="x"
        }
        $Findings = Invoke-AuditReadinessFindingRules -RunContext $RunContext -NormalizedAuditReadiness $Norm
        ($Findings | Where-Object FindingId -eq "AUDIT-004").Severity | Should -Be "Medium"
    }
}
