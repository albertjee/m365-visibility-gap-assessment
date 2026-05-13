function Invoke-EmailAuthenticationFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object[]]$NormalizedEmailAuthentication
    )

    $Findings = @()
    $Rows = @($NormalizedEmailAuthentication)

    if ($Rows.Count -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "EMAILAUTH-000" -RunContext $RunContext -Domain "Email Authentication" -Title "No email authentication data was normalized" -Severity "Informational" -Status "Unknown" -Observation "No accepted-domain SPF/DKIM/DMARC evidence was available to the finding engine." -Risk "The tool cannot assess email authentication posture." -Recommendation "Validate Exchange permissions and DNS resolution capability." -EvidenceFile "output/raw/email-authentication.json"
        return $Findings
    }

    foreach ($Row in $Rows) {
        if ($Row.SpfPresent -eq $false) {
            $Findings += New-M365AssessmentFinding -FindingId "EMAILAUTH-001" -RunContext $RunContext -Domain "Email Authentication" -Title "SPF record missing" -Severity "High" -Status "Missing" -Observation "Domain '$($Row.DomainName)' does not appear to have an SPF TXT record." -Risk "Missing SPF weakens sender authentication and spoofing resistance." -Recommendation "Publish an SPF record for the domain and validate authorized senders." -EvidenceFile $Row.EvidenceFile
        }
        elseif ($Row.SpfHardFail -eq $false) {
            $Findings += New-M365AssessmentFinding -FindingId "EMAILAUTH-002" -RunContext $RunContext -Domain "Email Authentication" -Title "SPF does not use hard fail" -Severity "Medium" -Status "Partial" -Observation "Domain '$($Row.DomainName)' has SPF, but hard fail '-all' was not detected." -Risk "Soft or neutral SPF endings may reduce enforcement strength." -Recommendation "Review sender inventory and move toward '-all' when ready." -EvidenceFile $Row.EvidenceFile
        }

        if ($Row.DkimConfigPresent -eq $false -or $Row.DkimEnabled -eq $false) {
            $Findings += New-M365AssessmentFinding -FindingId "EMAILAUTH-003" -RunContext $RunContext -Domain "Email Authentication" -Title "DKIM is missing or disabled" -Severity "High" -Status "Missing" -Observation "Domain '$($Row.DomainName)' does not appear to have enabled DKIM signing." -Risk "Missing DKIM weakens domain authentication and DMARC alignment." -Recommendation "Enable DKIM signing in Exchange Online and validate selector DNS records." -EvidenceFile $Row.EvidenceFile
        }

        if ($Row.DmarcPresent -eq $false) {
            $Findings += New-M365AssessmentFinding -FindingId "EMAILAUTH-004" -RunContext $RunContext -Domain "Email Authentication" -Title "DMARC record missing" -Severity "High" -Status "Missing" -Observation "Domain '$($Row.DomainName)' does not appear to have a DMARC record." -Risk "Missing DMARC prevents domain-level policy enforcement for spoofed mail." -Recommendation "Publish a DMARC record with reporting and progress toward quarantine/reject." -EvidenceFile $Row.EvidenceFile
        }
        else {
            if ($Row.DmarcPolicy -eq "none" -or [string]::IsNullOrWhiteSpace($Row.DmarcPolicy)) {
                $Findings += New-M365AssessmentFinding -FindingId "EMAILAUTH-005" -RunContext $RunContext -Domain "Email Authentication" -Title "DMARC is monitoring-only" -Severity "High" -Status "Visibility Only" -Observation "Domain '$($Row.DomainName)' has DMARC policy '$($Row.DmarcPolicy)'." -Risk "DMARC at p=none provides visibility but does not quarantine or reject spoofed mail." -Recommendation "Use DMARC reports to validate sender alignment and progress toward quarantine or reject." -EvidenceFile $Row.EvidenceFile -ConsultantNote "DMARC at p=none rejects nothing."
            }

            if (-not [string]::IsNullOrWhiteSpace($Row.DmarcPct) -and [int]$Row.DmarcPct -lt 100) {
                $Findings += New-M365AssessmentFinding -FindingId "EMAILAUTH-006" -RunContext $RunContext -Domain "Email Authentication" -Title "DMARC percentage is below 100" -Severity "Medium" -Status "Partial" -Observation "Domain '$($Row.DomainName)' has DMARC pct=$($Row.DmarcPct)." -Risk "DMARC enforcement may apply to only a portion of messages." -Recommendation "Review DMARC rollout state and increase pct to 100 when ready." -EvidenceFile $Row.EvidenceFile
            }

            if ([string]::IsNullOrWhiteSpace($Row.DmarcRua)) {
                $Findings += New-M365AssessmentFinding -FindingId "EMAILAUTH-007" -RunContext $RunContext -Domain "Email Authentication" -Title "DMARC aggregate reporting address missing" -Severity "Low" -Status "Partial" -Observation "Domain '$($Row.DomainName)' has no rua tag in the normalized DMARC record." -Risk "Without aggregate reports, DMARC tuning and sender discovery are harder to operationalize." -Recommendation "Add rua reporting to support monitoring and enforcement rollout." -EvidenceFile $Row.EvidenceFile
            }
        }
    }

    return $Findings
}
