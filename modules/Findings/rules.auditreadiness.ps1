function Invoke-AuditReadinessFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$NormalizedAuditReadiness
    )

    $Findings = @()
    $A = $NormalizedAuditReadiness

    if ($null -eq $A) {
        $Findings += New-M365AssessmentFinding -FindingId "AUDIT-000" -RunContext $RunContext -Domain "Audit and Evidence Readiness" -Title "Audit readiness data was not normalized" -Severity "Informational" -Status "Unknown" -Observation "No audit readiness normalized data was available." -Risk "The tool cannot assess investigation evidence posture." -Recommendation "Validate audit permissions and rerun the collector." -EvidenceFile "output/raw/audit-readiness.json"
        return $Findings
    }

    if ($A.UnifiedAuditSampleCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "AUDIT-001" -RunContext $RunContext -Domain "Audit and Evidence Readiness" -Title "Unified audit sample unavailable or empty" -Severity "Medium" -Status "Unknown" -Observation "No unified audit sample records were normalized." -Risk "If audit evidence is unavailable, incident reconstruction may be impaired." -Recommendation "Validate unified audit availability, permissions, and retention expectations." -EvidenceFile $A.EvidenceFile -ConsultantNote "If evidence expires before the investigation begins, the control story becomes unverifiable."
    }

    if ($A.SignInSampleCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "AUDIT-002" -RunContext $RunContext -Domain "Audit and Evidence Readiness" -Title "Sign-in log sample unavailable or empty" -Severity "Medium" -Status "Unknown" -Observation "No sign-in log sample records were normalized." -Risk "Without sign-in evidence, Conditional Access and identity events cannot be reliably validated." -Recommendation "Validate AuditLog.Read.All permission, Entra log availability, and retention." -EvidenceFile $A.EvidenceFile -ConsultantNote "The policy says what should happen. The sign-in log shows what did happen."
    }

    if ($A.DirectoryAuditSampleCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "AUDIT-003" -RunContext $RunContext -Domain "Audit and Evidence Readiness" -Title "Directory audit sample unavailable or empty" -Severity "Low" -Status "Unknown" -Observation "No directory audit sample records were normalized." -Risk "Directory change reconstruction may be limited." -Recommendation "Validate directory audit log availability and permissions." -EvidenceFile $A.EvidenceFile
    }

    if ($A.MailboxAuditSampleCount -gt 0 -and $A.MailboxAuditDisabledCount -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "AUDIT-004" -RunContext $RunContext -Domain "Audit and Evidence Readiness" -Title "Mailbox audit disabled in sample" -Severity "Medium" -Status "Partial" -Observation "$($A.MailboxAuditDisabledCount) mailbox audit sample row(s) indicate AuditEnabled is false." -Risk "Mailbox investigation evidence may be incomplete for affected mailboxes." -Recommendation "Validate mailbox audit posture and retention requirements." -EvidenceFile $A.EvidenceFile
    }

    if ($A.AdminAuditConfigVisible -eq $false) {
        $Findings += New-M365AssessmentFinding -FindingId "AUDIT-005" -RunContext $RunContext -Domain "Audit and Evidence Readiness" -Title "Admin audit configuration was not visible" -Severity "Low" -Status "Unknown" -Observation "Admin audit configuration was not collected or normalized." -Risk "Administrative action evidence readiness cannot be validated." -Recommendation "Validate Exchange admin audit permissions and configuration." -EvidenceFile $A.EvidenceFile
    }

    return $Findings
}
