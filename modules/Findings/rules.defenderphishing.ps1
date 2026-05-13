function Invoke-DefenderPhishingFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$NormalizedDefenderPhishing
    )

    $Findings = @()
    $D = $NormalizedDefenderPhishing

    if ($null -eq $D) {
        $Findings += New-M365AssessmentFinding -FindingId "PHISH-000" -RunContext $RunContext -Domain "Defender Phishing Controls" -Title "Defender phishing data was not normalized" -Severity "Informational" -Status "Unknown" -Observation "No Defender phishing normalized data was available." -Risk "The tool cannot assess phishing control posture." -Recommendation "Validate Exchange Online permissions and rerun the collector." -EvidenceFile "output/raw/defender-phishing.json"
        return $Findings
    }

    if ($D.AntiPhishPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PHISH-001" -RunContext $RunContext -Domain "Defender Phishing Controls" -Title "No anti-phish policies detected" -Severity "High" -Status "Missing" -Observation "No anti-phish policies were normalized." -Risk "The tenant may lack explicit anti-phishing and impersonation protection policy coverage." -Recommendation "Validate Defender for Office 365 licensing and configure anti-phish policies for users, executives, domains, and high-risk groups." -EvidenceFile $D.EvidenceFile -ConsultantNote "Executive impersonation protection should be explicit, not assumed."
    }

    if ($D.UserImpersonationPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PHISH-002" -RunContext $RunContext -Domain "Defender Phishing Controls" -Title "No user impersonation protection detected" -Severity "High" -Status "Partial" -Observation "No anti-phish policy was normalized with targeted user impersonation protection." -Risk "Executives and high-authority senders may be exposed to business email compromise impersonation attempts." -Recommendation "Configure targeted user impersonation protection for C-suite, finance, HR, legal, and executive assistants." -EvidenceFile $D.EvidenceFile -ConsultantNote "C-suite risk is business authority mapped into identity risk."
    }

    if ($D.SafeLinksPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PHISH-003" -RunContext $RunContext -Domain "Defender Phishing Controls" -Title "No Safe Links policies detected" -Severity "High" -Status "Missing" -Observation "No Safe Links policies were normalized." -Risk "Users may not be protected from malicious URL rewriting, detonation, or time-of-click inspection." -Recommendation "Configure Safe Links policies and validate scope for executives, privileged users, and high-risk departments." -EvidenceFile $D.EvidenceFile -ConsultantNote "Safe Links protects scoped users, not the tenant in theory."
    }

    if ($D.SafeAttachmentPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PHISH-004" -RunContext $RunContext -Domain "Defender Phishing Controls" -Title "No Safe Attachments policies detected" -Severity "High" -Status "Missing" -Observation "No Safe Attachments policies were normalized." -Risk "Users may not be protected from attachment detonation and malware inspection before delivery." -Recommendation "Configure Safe Attachments policies and validate scope for executives, privileged users, and high-risk departments." -EvidenceFile $D.EvidenceFile
    }

    if ($D.TenantAllowBlockListItemCount -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PHISH-005" -RunContext $RunContext -Domain "Defender Phishing Controls" -Title "Tenant Allow/Block List contains entries" -Severity "Informational" -Status "Partial" -Observation "$($D.TenantAllowBlockListItemCount) Tenant Allow/Block List item(s) were normalized." -Risk "Allow entries can create bypass paths if not governed and expired." -Recommendation "Review allow entries for owner, justification, expiration, and risk." -EvidenceFile $D.EvidenceFile -ConsultantNote "Security bypasses need lifecycle governance."
    }

    return $Findings
}
