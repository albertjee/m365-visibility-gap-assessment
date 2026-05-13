function Invoke-IntuneComplianceFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$NormalizedIntuneCompliance
    )

    $Findings = @()
    $I = $NormalizedIntuneCompliance

    if ($null -eq $I) {
        $Findings += New-M365AssessmentFinding -FindingId "INTUNE-000" -RunContext $RunContext -Domain "Intune Compliance" -Title "Intune compliance data was not normalized" -Severity "Informational" -Status "Unknown" -Observation "No Intune compliance normalized data was available." -Risk "The tool cannot assess device compliance posture." -Recommendation "Validate Intune licensing and Graph permissions." -EvidenceFile "output/raw/intune-compliance.json"
        return $Findings
    }

    if ($I.PolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "INTUNE-001" -RunContext $RunContext -Domain "Intune Compliance" -Title "No Intune compliance policies detected" -Severity "High" -Status "Missing" -Observation "No device compliance policies were normalized." -Risk "Device trust may not be measured or enforced through Intune compliance." -Recommendation "Create platform-appropriate compliance policies and use them in Conditional Access where appropriate." -EvidenceFile "output/normalized/intune-compliance.normalized.json" -ConsultantNote "Device compliance matters only if access decisions consume it."
    }

    if ($I.PolicyCount -gt 0 -and $I.AssignedPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "INTUNE-002" -RunContext $RunContext -Domain "Intune Compliance" -Title "Compliance policies appear unassigned" -Severity "High" -Status "Visibility Only" -Observation "$($I.PolicyCount) compliance policies exist, but none appear assigned." -Risk "Unassigned compliance policies enforce nothing." -Recommendation "Assign compliance policies to appropriate user/device groups and validate reporting." -EvidenceFile "output/normalized/intune-compliance.normalized.json" -ConsultantNote "Compliance policies that are not assigned enforce nothing."
    }

    if ($I.ManagedDeviceCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "INTUNE-003" -RunContext $RunContext -Domain "Intune Compliance" -Title "No managed devices visible" -Severity "Informational" -Status "Unknown" -Observation "No managed devices were normalized." -Risk "The tool cannot determine device compliance outcomes." -Recommendation "Validate Intune licensing, permissions, and whether the tenant uses Intune-managed devices." -EvidenceFile "output/normalized/intune-compliance.normalized.json"
    }

    if ($I.NonCompliantDeviceCount -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "INTUNE-004" -RunContext $RunContext -Domain "Intune Compliance" -Title "Noncompliant devices detected" -Severity "Medium" -Status "Partial" -Observation "$($I.NonCompliantDeviceCount) managed device(s) are noncompliant." -Risk "Noncompliant devices may still represent access exposure if Conditional Access does not consume compliance state." -Recommendation "Review noncompliant devices and validate CA enforcement for compliant-device requirements." -EvidenceFile "output/normalized/intune-compliance.normalized.json"
    }

    if ($I.UnknownComplianceDeviceCount -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "INTUNE-005" -RunContext $RunContext -Domain "Intune Compliance" -Title "Devices with unknown or ambiguous compliance state detected" -Severity "Low" -Status "Partial" -Observation "$($I.UnknownComplianceDeviceCount) managed device(s) have unknown or ambiguous compliance state." -Risk "Unknown compliance states reduce confidence in device trust posture." -Recommendation "Review device sync, enrollment health, and compliance evaluation status." -EvidenceFile "output/normalized/intune-compliance.normalized.json"
    }

    return $Findings
}
