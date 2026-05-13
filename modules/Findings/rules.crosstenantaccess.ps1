function Invoke-CrossTenantAccessFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$NormalizedCrossTenantAccess
    )

    $Findings = @()
    $X = $NormalizedCrossTenantAccess

    if ($null -eq $X) {
        $Findings += New-M365AssessmentFinding -FindingId "XTAP-000" -RunContext $RunContext -Domain "Cross-Tenant Access" -Title "Cross-tenant access data was not normalized" -Severity "Informational" -Status "Unknown" -Observation "No cross-tenant normalized data was available." -Risk "The tool cannot assess cross-tenant trust posture." -Recommendation "Validate Policy.Read.All permissions and rerun the collector." -EvidenceFile "output/raw/cross-tenant-access.json"
        return $Findings
    }

    if ($X.OutboundUsersAccessType -match "allowed|allow" -or [string]::IsNullOrWhiteSpace($X.OutboundUsersAccessType)) {
        $Findings += New-M365AssessmentFinding -FindingId "XTAP-001" -RunContext $RunContext -Domain "Cross-Tenant Access" -Title "Default outbound cross-tenant access appears permissive" -Severity "High" -Status "Partial" -Observation "Default outbound users access type is '$($X.OutboundUsersAccessType)'." -Risk "Permissive outbound collaboration can become a data-exfiltration path to unmanaged tenants." -Recommendation "Review outbound B2B collaboration defaults and define partner-specific restrictions where appropriate." -EvidenceFile $X.EvidenceFile -ConsultantNote "Outbound access is a data-exfiltration path when unmanaged."
    }

    if ($X.InboundUsersAccessType -match "allowed|allow" -or [string]::IsNullOrWhiteSpace($X.InboundUsersAccessType)) {
        $Findings += New-M365AssessmentFinding -FindingId "XTAP-002" -RunContext $RunContext -Domain "Cross-Tenant Access" -Title "Default inbound cross-tenant access appears permissive" -Severity "Medium" -Status "Partial" -Observation "Default inbound users access type is '$($X.InboundUsersAccessType)'." -Risk "Permissive inbound collaboration may allow broad external identity access without partner-specific governance." -Recommendation "Review inbound defaults and establish partner-specific access posture for trusted organizations." -EvidenceFile $X.EvidenceFile -ConsultantNote "Guest access is not the perimeter anymore. Cross-tenant trust is."
    }

    if ($X.TrustsExternalMfa -eq $true) {
        $Findings += New-M365AssessmentFinding -FindingId "XTAP-003" -RunContext $RunContext -Domain "Cross-Tenant Access" -Title "External MFA trust is enabled" -Severity "Medium" -Status "Partial" -Observation "Inbound trust indicates external MFA claims may be accepted." -Risk "Trusting another tenant's MFA is an architectural decision that requires partner governance." -Recommendation "Validate partner trust model and document which organizations are allowed to satisfy MFA externally." -EvidenceFile $X.EvidenceFile
    }

    if ($X.TrustsExternalCompliantDevice -eq $true) {
        $Findings += New-M365AssessmentFinding -FindingId "XTAP-004" -RunContext $RunContext -Domain "Cross-Tenant Access" -Title "External compliant-device trust is enabled" -Severity "High" -Status "Partial" -Observation "Inbound trust indicates external compliant-device claims may be accepted." -Risk "External device compliance claims depend on another tenant's device governance and should not be trusted casually." -Recommendation "Review partner-specific trust and avoid broad default trust of external device claims." -EvidenceFile $X.EvidenceFile
    }

    if ($X.PartnerPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "XTAP-005" -RunContext $RunContext -Domain "Cross-Tenant Access" -Title "No partner-specific cross-tenant access policies detected" -Severity "Informational" -Status "Unknown" -Observation "No partner-specific cross-tenant access policies were normalized." -Risk "The tenant may rely primarily on defaults rather than explicit partner governance." -Recommendation "Review whether named partner policies are needed for strategic vendors, subsidiaries, M&A entities, or high-risk collaborations." -EvidenceFile $X.EvidenceFile
    }

    return $Findings
}
