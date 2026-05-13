function Invoke-OAuthConsentFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$NormalizedOAuthConsent
    )

    $Findings = @()
    if ($null -eq $NormalizedOAuthConsent) {
        $Findings += New-M365AssessmentFinding -FindingId "OAUTH-000" -RunContext $RunContext -Domain "OAuth Consent and Enterprise Apps" -Title "OAuth consent data was not normalized" -Severity "Informational" -Status "Unknown" -Observation "No OAuth normalized data was available." -Risk "The tool cannot assess consent phishing exposure." -Recommendation "Validate Graph permissions and rerun the collector." -EvidenceFile "output/raw/oauth-consent.json"
        return $Findings
    }

    if ($NormalizedOAuthConsent.UserConsentAppearsAllowed -eq $true) {
        $Findings += New-M365AssessmentFinding -FindingId "OAUTH-001" -RunContext $RunContext -Domain "OAuth Consent and Enterprise Apps" -Title "User consent appears enabled" -Severity "Medium" -Status "Partial" -Observation "Authorization policy indicates permission grant policies are assigned to the default user role." -Risk "Broad user consent can increase consent-phishing exposure." -Recommendation "Review user consent settings, admin consent workflow, and app consent policies." -EvidenceFile "output/normalized/oauth-consent.normalized.json" -ConsultantNote "OAuth consent is where phishing becomes durable access."
    }

    $HighRiskGrants = @($NormalizedOAuthConsent.OAuthGrantRows | Where-Object { $_.HighRiskScopeCount -gt 0 })
    if ($HighRiskGrants.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "OAUTH-002" -RunContext $RunContext -Domain "OAuth Consent and Enterprise Apps" -Title "High-risk delegated OAuth permissions detected" -Severity "High" -Status "Bypass Exposure" -Observation "$($HighRiskGrants.Count) OAuth grant(s) include high-risk delegated permissions." -Risk "Delegated app permissions such as mail, files, sites, directory, or offline access can preserve access after phishing." -Recommendation "Review high-risk grants, publisher trust, owner, consent type, and business justification." -EvidenceFile "output/normalized/oauth-consent.normalized.json" -PermissionDependency "DelegatedPermissionGrant.Read.All"
    }

    $OfflineAccess = @($NormalizedOAuthConsent.OAuthGrantRows | Where-Object HasOfflineAccess -eq $true)
    if ($OfflineAccess.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "OAUTH-003" -RunContext $RunContext -Domain "OAuth Consent and Enterprise Apps" -Title "OAuth grants include offline_access" -Severity "Medium" -Status "Bypass Exposure" -Observation "$($OfflineAccess.Count) OAuth grant(s) include offline_access." -Risk "Refresh-token style access can extend application access beyond the initial interactive session." -Recommendation "Review offline_access grants and revoke unnecessary delegated permissions." -EvidenceFile "output/normalized/oauth-consent.normalized.json"
    }

    $UnverifiedGrantApps = @($NormalizedOAuthConsent.OAuthGrantRows | Where-Object { $_.IsPublisherVerified -eq $false -and $_.HighRiskScopeCount -gt 0 })
    if ($UnverifiedGrantApps.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "OAUTH-004" -RunContext $RunContext -Domain "OAuth Consent and Enterprise Apps" -Title "High-risk grants to apps without verified publisher" -Severity "High" -Status "Bypass Exposure" -Observation "$($UnverifiedGrantApps.Count) high-risk grant(s) are associated with apps without a normalized verified publisher." -Risk "Unverified publisher apps with high-risk delegated permissions increase consent-phishing and data-exposure risk." -Recommendation "Review app publisher, consent source, owner, and necessity; revoke untrusted grants." -EvidenceFile "output/normalized/oauth-consent.normalized.json"
    }

    return $Findings
}
