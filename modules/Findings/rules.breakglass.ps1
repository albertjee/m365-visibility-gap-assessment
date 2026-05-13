function Invoke-BreakGlassFindingRules {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$RunContext,[object[]]$NormalizedBreakGlass)

    $Findings = @()
    $Accounts = @($NormalizedBreakGlass)

    if ($Accounts.Count -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "BG-000" -RunContext $RunContext -Domain "Break-Glass Account Resilience" -Title "No break-glass accounts are configured for assessment" -Severity "High" -Status "Unknown" -Observation "No break-glass UPNs were configured in the assessment configuration." -Risk "The tool cannot validate emergency access resilience." -Recommendation "Add the expected break-glass account UPNs to assessment.config.json and rerun the assessment." -EvidenceFile "output/raw/breakglass-readiness.json" -ConsultantNote "A break-glass account is not safe because it bypasses Conditional Access; it is safe only when intentional, monitored, cloud-only, and operationally controlled."
        return $Findings
    }

    if ($Accounts.Count -lt 2) {
        $Findings += New-M365AssessmentFinding -FindingId "BG-001" -RunContext $RunContext -Domain "Break-Glass Account Resilience" -Title "Fewer than two break-glass accounts configured" -Severity "High" -Status "Partial" -Observation "$($Accounts.Count) break-glass account was configured for validation." -Risk "A single emergency account creates recovery fragility if the account is unavailable." -Recommendation "Maintain two separately governed cloud-only emergency access accounts." -EvidenceFile "output/normalized/breakglass-readiness.normalized.json"
    }

    foreach ($Account in $Accounts) {
        if ($Account.Found -eq $false) {
            $Findings += New-M365AssessmentFinding -FindingId "BG-002" -RunContext $RunContext -Domain "Break-Glass Account Resilience" -Title "Configured break-glass account was not found" -Severity "Critical" -Status "Missing" -Observation "Configured account '$($Account.ConfiguredUserPrincipalName)' was not found." -Risk "Emergency access may fail during a tenant lockout scenario." -Recommendation "Validate the break-glass UPN and confirm account existence." -EvidenceFile $Account.EvidenceFile
            continue
        }

        if ($Account.IsCloudOnly -eq $false) {
            $Findings += New-M365AssessmentFinding -FindingId "BG-003" -RunContext $RunContext -Domain "Break-Glass Account Resilience" -Title "Break-glass account is not cloud-only" -Severity "Critical" -Status "Bypass Exposure" -Observation "Break-glass account '$($Account.ConfiguredUserPrincipalName)' appears synchronized from on-premises identity." -Risk "A synced emergency account may be vulnerable to on-premises compromise, sync failure, or hybrid identity outage." -Recommendation "Use cloud-only emergency access accounts with separate governance and monitoring." -EvidenceFile $Account.EvidenceFile -EvidenceObjectId $Account.UserId
        }

        if ($Account.HasPrivilegedRoleAssignment -eq $false) {
            $Findings += New-M365AssessmentFinding -FindingId "BG-004" -RunContext $RunContext -Domain "Break-Glass Account Resilience" -Title "Break-glass account has no privileged role assignment" -Severity "High" -Status "Partial" -Observation "Break-glass account '$($Account.ConfiguredUserPrincipalName)' was not correlated to an active privileged role assignment." -Risk "The account may not be able to recover administrative access during an outage." -Recommendation "Validate emergency access role assignment and document intended recovery procedure." -EvidenceFile $Account.EvidenceFile -EvidenceObjectId $Account.UserId
        }

        if ($Account.RecentSignInCount -gt 0) {
            $Findings += New-M365AssessmentFinding -FindingId "BG-005" -RunContext $RunContext -Domain "Break-Glass Account Resilience" -Title "Recent break-glass sign-in activity was observed" -Severity "Medium" -Status "Partial" -Observation "Break-glass account '$($Account.ConfiguredUserPrincipalName)' has $($Account.RecentSignInCount) sign-in event(s) in the lookback window." -Risk "Emergency access accounts should have exceptional, explainable use only." -Recommendation "Review sign-in events and confirm whether usage was authorized, tested, or suspicious." -EvidenceFile $Account.EvidenceFile -EvidenceObjectId $Account.UserId
        }
    }

    return $Findings
}
