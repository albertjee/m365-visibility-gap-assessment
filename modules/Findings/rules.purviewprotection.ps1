function Invoke-PurviewProtectionFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$NormalizedPurviewProtection
    )

    $Findings = @()
    $P = $NormalizedPurviewProtection

    if ($null -eq $P) {
        $Findings += New-M365AssessmentFinding -FindingId "PURVIEW-000" -RunContext $RunContext -Domain "Purview Data Protection" -Title "Purview protection data was not normalized" -Severity "Informational" -Status "Unknown" -Observation "No Purview normalized data was available." -Risk "The tool cannot assess data protection policy posture." -Recommendation "Validate Purview permissions, licensing, and IPPS connection." -EvidenceFile "output/raw/purview-protection.json"
        return $Findings
    }

    if ($P.LabelCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PURVIEW-001" -RunContext $RunContext -Domain "Purview Data Protection" -Title "No sensitivity labels detected" -Severity "Medium" -Status "Missing" -Observation "No sensitivity labels were normalized." -Risk "The tenant may lack a usable data classification foundation." -Recommendation "Define and publish sensitivity labels aligned to business data classification needs." -EvidenceFile "output/normalized/purview-protection.normalized.json"
    }

    if ($P.LabelPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PURVIEW-002" -RunContext $RunContext -Domain "Purview Data Protection" -Title "No sensitivity label policies detected" -Severity "Medium" -Status "Missing" -Observation "No sensitivity label policies were normalized." -Risk "Labels that are not published to users cannot be consistently applied." -Recommendation "Publish sensitivity labels through scoped label policies." -EvidenceFile "output/normalized/purview-protection.normalized.json" -ConsultantNote "Labels that are not published protect nothing."
    }

    if ($P.LabelPolicyCount -gt 0 -and $P.EnabledLabelPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PURVIEW-003" -RunContext $RunContext -Domain "Purview Data Protection" -Title "Sensitivity label policies appear disabled" -Severity "High" -Status "Visibility Only" -Observation "$($P.LabelPolicyCount) label policies exist, but none appear enabled." -Risk "Disabled label policies do not publish labels to users." -Recommendation "Enable appropriate label policies after validation." -EvidenceFile "output/normalized/purview-protection.normalized.json"
    }

    if ($P.DlpPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PURVIEW-004" -RunContext $RunContext -Domain "Purview Data Protection" -Title "No DLP policies detected" -Severity "High" -Status "Missing" -Observation "No DLP policies were normalized." -Risk "The tenant may lack enforcement for sensitive-data exfiltration scenarios." -Recommendation "Define DLP policies for priority data types and business workflows." -EvidenceFile "output/normalized/purview-protection.normalized.json"
    }

    if ($P.DlpPoliciesInSimulationOrTestCount -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PURVIEW-005" -RunContext $RunContext -Domain "Purview Data Protection" -Title "DLP policies appear to be in test or simulation mode" -Severity "High" -Status "Visibility Only" -Observation "$($P.DlpPoliciesInSimulationOrTestCount) DLP policy/policies appear to be in test, audit, or simulation-like mode." -Risk "DLP in simulation or test mode may detect activity but not enforce blocking or restriction." -Recommendation "Review policy readiness and move validated policies into enforcement." -EvidenceFile "output/normalized/purview-protection.normalized.json" -ConsultantNote "DLP in simulation mode blocks nothing."
    }

    $NoRulePolicies = @($P.DlpPolicyRows | Where-Object { $_.RuleCount -eq 0 })
    if ($NoRulePolicies.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PURVIEW-006" -RunContext $RunContext -Domain "Purview Data Protection" -Title "DLP policies without normalized rules detected" -Severity "Medium" -Status "Partial" -Observation "$($NoRulePolicies.Count) DLP policy/policies have no normalized rules." -Risk "Policies without rules may not evaluate or enforce meaningful conditions." -Recommendation "Review DLP rule configuration for each policy." -EvidenceFile "output/normalized/purview-protection.normalized.json"
    }

    return $Findings
}
