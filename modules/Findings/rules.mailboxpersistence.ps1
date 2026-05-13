function Invoke-MailboxPersistenceFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$NormalizedMailboxPersistence
    )

    $Findings = @()
    if ($null -eq $NormalizedMailboxPersistence) {
        $Findings += New-M365AssessmentFinding -FindingId "MBX-000" -RunContext $RunContext -Domain "Mailbox Persistence and BEC" -Title "Mailbox persistence data was not normalized" -Severity "Informational" -Status "Unknown" -Observation "No mailbox persistence normalized data was available." -Risk "The tool cannot assess mailbox forwarding, inbox rules, or delegation exposure." -Recommendation "Validate Exchange Online permissions and rerun the collector." -EvidenceFile "output/raw/mailbox-persistence.json"
        return $Findings
    }

    $MailboxRows = @($NormalizedMailboxPersistence.MailboxRows)
    $RuleRows = @($NormalizedMailboxPersistence.InboxRuleRows)
    $FullAccessRows = @($NormalizedMailboxPersistence.FullAccessRows)
    $SendAsRows = @($NormalizedMailboxPersistence.SendAsRows)

    $ExternalForwarding = @($MailboxRows | Where-Object ExternalForwardingDetected -eq $true)
    if ($ExternalForwarding.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MBX-001" -RunContext $RunContext -Domain "Mailbox Persistence and BEC" -Title "External mailbox forwarding detected" -Severity "Critical" -Status "Bypass Exposure" -Observation "$($ExternalForwarding.Count) mailbox(es) appear to forward externally." -Risk "External forwarding can create a persistent exfiltration path after phishing or mailbox compromise." -Recommendation "Review all external forwarding, disable unauthorized forwarding, and validate transport-level forwarding controls." -EvidenceFile "output/normalized/mailbox-persistence.normalized.json" -ConsultantNote "In BEC scenarios, the mailbox becomes the attacker's operating environment."
    }

    $DeliverAndForward = @($MailboxRows | Where-Object { $_.HasForwarding -eq $true -and $_.DeliverToMailboxAndForward -eq $true })
    if ($DeliverAndForward.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MBX-002" -RunContext $RunContext -Domain "Mailbox Persistence and BEC" -Title "Deliver-and-forward is enabled" -Severity "High" -Status "Bypass Exposure" -Observation "$($DeliverAndForward.Count) mailbox(es) deliver locally and forward elsewhere." -Risk "Deliver-and-forward can hide exfiltration because users still receive local mail." -Recommendation "Review forwarding destinations and business justification." -EvidenceFile "output/normalized/mailbox-persistence.normalized.json"
    }

    $ExternalRules = @($RuleRows | Where-Object { $_.Enabled -eq $true -and $_.ExternalForwardOrRedirect -eq $true })
    if ($ExternalRules.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MBX-003" -RunContext $RunContext -Domain "Mailbox Persistence and BEC" -Title "Inbox rules forward or redirect externally" -Severity "Critical" -Status "Bypass Exposure" -Observation "$($ExternalRules.Count) enabled inbox rule(s) appear to forward or redirect externally." -Risk "Inbox forwarding rules are common post-compromise persistence and exfiltration indicators." -Recommendation "Investigate rule creation context, disable unauthorized rules, and review sign-in/audit history." -EvidenceFile "output/normalized/mailbox-persistence.normalized.json"
    }

    $SuspiciousDeleteRules = @($RuleRows | Where-Object {
        $_.Enabled -eq $true -and ($_.DeleteMessage -eq $true -or -not [string]::IsNullOrWhiteSpace($_.MoveToFolder) -or $_.MarkAsRead -eq $true)
    })
    if ($SuspiciousDeleteRules.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MBX-004" -RunContext $RunContext -Domain "Mailbox Persistence and BEC" -Title "Inbox rules may hide or move mail" -Severity "Medium" -Status "Partial" -Observation "$($SuspiciousDeleteRules.Count) enabled inbox rule(s) delete, move, or mark mail as read." -Risk "Rules that hide or move messages can support BEC concealment or persistence." -Recommendation "Review these rules for legitimate business purpose and creation history." -EvidenceFile "output/normalized/mailbox-persistence.normalized.json"
    }

    if ($FullAccessRows.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MBX-005" -RunContext $RunContext -Domain "Mailbox Persistence and BEC" -Title "Mailbox FullAccess permissions detected" -Severity "Medium" -Status "Partial" -Observation "$($FullAccessRows.Count) non-inherited FullAccess permission row(s) were normalized." -Risk "FullAccess delegation can expose mailbox contents and support indirect executive or finance mailbox access." -Recommendation "Review mailbox delegates, especially for executive, finance, HR, and legal mailboxes." -EvidenceFile "output/normalized/mailbox-persistence.normalized.json" -ConsultantNote "Protecting the CEO while ignoring the CEO's delegate is not executive protection."
    }

    if ($SendAsRows.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MBX-006" -RunContext $RunContext -Domain "Mailbox Persistence and BEC" -Title "SendAs permissions detected" -Severity "High" -Status "Partial" -Observation "$($SendAsRows.Count) SendAs permission row(s) were normalized." -Risk "SendAs rights can support impersonation and business email compromise scenarios." -Recommendation "Review SendAs rights for least privilege, owner approval, and business justification." -EvidenceFile "output/normalized/mailbox-persistence.normalized.json"
    }

    $SendOnBehalf = @($MailboxRows | Where-Object { $_.SendOnBehalfCount -gt 0 })
    if ($SendOnBehalf.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MBX-007" -RunContext $RunContext -Domain "Mailbox Persistence and BEC" -Title "SendOnBehalf delegation detected" -Severity "Medium" -Status "Partial" -Observation "$($SendOnBehalf.Count) mailbox(es) have SendOnBehalf delegation." -Risk "SendOnBehalf rights can enable delegated business-authority messaging paths." -Recommendation "Review SendOnBehalf assignments for executives, finance, HR, and legal mailboxes." -EvidenceFile "output/normalized/mailbox-persistence.normalized.json"
    }

    return $Findings
}
