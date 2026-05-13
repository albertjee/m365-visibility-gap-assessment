function Invoke-ExecutiveProtectionFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$NormalizedExecutiveProtection
    )

    $Findings = @()
    $E = $NormalizedExecutiveProtection

    if ($null -eq $E) {
        $Findings += New-M365AssessmentFinding -FindingId "EXEC-000" -RunContext $RunContext -Domain "Executive Protection" -Title "Executive protection data was not normalized" -Severity "Informational" -Status "Unknown" -Observation "No executive protection normalized data was available." -Risk "The tool cannot assess C-suite exposure posture." -Recommendation "Validate executive group configuration and Graph permissions." -EvidenceFile "output/raw/executive-protection.json"
        return $Findings
    }

    if ($E.ExecutiveGroupFound -eq $false) {
        $Findings += New-M365AssessmentFinding -FindingId "EXEC-001" -RunContext $RunContext -Domain "Executive Protection" -Title "Configured executive group was not found" -Severity "Medium" -Status "Unknown" -Observation "Executive group '$($E.ExecutiveGroupName)' was not found or not visible." -Risk "Executive protection correlation may rely on weaker title-based discovery." -Recommendation "Create and maintain a protected executive group for CA, Defender, MAM, and monitoring scopes." -EvidenceFile "output/raw/executive-protection.json" -ConsultantNote "Executives are a protected identity tier, even when they are not administrators."
    }

    if ($E.ExecutiveCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "EXEC-002" -RunContext $RunContext -Domain "Executive Protection" -Title "No executive users discovered" -Severity "High" -Status "Unknown" -Observation "No executive users were discovered from group membership or title fallback." -Risk "The tool cannot validate C-suite phishing, MFA, mailbox, OAuth, or mobile protection exposure." -Recommendation "Populate the configured executive group or adjust executive title patterns." -EvidenceFile "output/normalized/executive-protection.normalized.json"
        return $Findings
    }

    $NotMfa = @($E.ScoreRows | Where-Object IsMfaCapable -eq $false)
    if ($NotMfa.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "EXEC-003" -RunContext $RunContext -Domain "Executive Protection" -Title "Executive users are not MFA capable or lack MFA evidence" -Severity "Critical" -Status "Partial" -Observation "$($NotMfa.Count) executive scorecard row(s) indicate not MFA capable or no MFA evidence." -Risk "Executive identities without MFA readiness are high-value phishing and BEC targets." -Recommendation "Validate executive MFA enforcement and move executives toward phishing-resistant authentication." -EvidenceFile "output/normalized/executive-protection.normalized.json" -ConsultantNote "C-suite risk is business authority mapped into identity risk."
    }

    $WeakAuth = @($E.ScoreRows | Where-Object HasWeakAuthMethod -eq $true)
    if ($WeakAuth.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "EXEC-004" -RunContext $RunContext -Domain "Executive Protection" -Title "Executive users have weak authentication methods" -Severity "High" -Status "Partial" -Observation "$($WeakAuth.Count) executive scorecard row(s) include SMS or voice-style methods." -Risk "Weak MFA methods are more exposed to social engineering, SIM-swap, and phishing-resistant MFA gaps." -Recommendation "Require phishing-resistant authentication for executives." -EvidenceFile "output/normalized/executive-protection.normalized.json"
    }

    $MailboxForwarding = @($E.ScoreRows | Where-Object { $_.ExternalMailboxForwarding -eq $true -or $_.ExternalInboxForwardingRuleCount -gt 0 })
    if ($MailboxForwarding.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "EXEC-005" -RunContext $RunContext -Domain "Executive Protection" -Title "Executive mailbox forwarding exposure detected" -Severity "Critical" -Status "Bypass Exposure" -Observation "$($MailboxForwarding.Count) executive scorecard row(s) indicate mailbox forwarding or inbox-rule forwarding exposure." -Risk "Executive mailbox forwarding can create persistent exfiltration and BEC exposure." -Recommendation "Immediately validate forwarding, inbox rules, audit history, and sign-in activity for affected executives." -EvidenceFile "output/normalized/executive-protection.normalized.json" -ConsultantNote "Protecting the CEO while ignoring mailbox persistence is not executive protection."
    }

    $OAuth = @($E.ScoreRows | Where-Object HighRiskOAuthGrantCount -gt 0)
    if ($OAuth.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "EXEC-006" -RunContext $RunContext -Domain "Executive Protection" -Title "Executive high-risk OAuth grants detected" -Severity "High" -Status "Bypass Exposure" -Observation "$($OAuth.Count) executive scorecard row(s) include high-risk OAuth grants." -Risk "Delegated OAuth grants can preserve access to executive data after phishing." -Recommendation "Review and revoke unnecessary high-risk OAuth grants for executives." -EvidenceFile "output/normalized/executive-protection.normalized.json" -ConsultantNote "OAuth consent is where phishing becomes durable access."
    }

    $NoAllUserCA = @($E.ScoreRows | Where-Object AllUserCAPolicyCount -eq 0)
    if ($NoAllUserCA.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "EXEC-007" -RunContext $RunContext -Domain "Executive Protection" -Title "Executive CA coverage was not clearly evidenced" -Severity "Medium" -Status "Unknown" -Observation "$($NoAllUserCA.Count) executive scorecard row(s) were not correlated to obvious all-user enabled CA coverage." -Risk "Executive access may not be consistently governed by Conditional Access." -Recommendation "Validate executive-specific or all-user Conditional Access coverage and exclusions." -EvidenceFile "output/normalized/executive-protection.normalized.json"
    }

    return $Findings
}
