function Invoke-IntuneAppProtectionFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$NormalizedAppProtection
    )

    $Findings = @()
    $A = $NormalizedAppProtection

    if ($null -eq $A) {
        $Findings += New-M365AssessmentFinding -FindingId "MAM-000" -RunContext $RunContext -Domain "Intune App Protection / MAM" -Title "App Protection data was not normalized" -Severity "Informational" -Status "Unknown" -Observation "No App Protection normalized data was available." -Risk "The tool cannot assess BYOD app-level data protection posture." -Recommendation "Validate Intune licensing and DeviceManagementApps.Read.All permission." -EvidenceFile "output/raw/intune-app-protection.json"
        return $Findings
    }

    if ($A.PolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MAM-001" -RunContext $RunContext -Domain "Intune App Protection / MAM" -Title "No App Protection policies detected" -Severity "High" -Status "Missing" -Observation "No managed app protection policies were normalized." -Risk "Corporate data on unmanaged or BYOD devices may lack app-level protection." -Recommendation "Create App Protection policies for Outlook, Teams, and Microsoft 365 mobile apps." -EvidenceFile "output/normalized/intune-app-protection.normalized.json" -ConsultantNote "MDM protects managed devices. MAM protects corporate data on devices you do not own."
    }

    if ($A.PolicyCount -gt 0 -and $A.AssignedPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MAM-002" -RunContext $RunContext -Domain "Intune App Protection / MAM" -Title "App Protection policies appear unassigned" -Severity "High" -Status "Visibility Only" -Observation "$($A.PolicyCount) App Protection policies exist, but none appear assigned." -Risk "Unassigned App Protection policies do not protect mobile app data." -Recommendation "Assign App Protection policies to appropriate user groups, especially executives and high-risk departments." -EvidenceFile "output/normalized/intune-app-protection.normalized.json"
    }

    if ($A.PolicyCount -gt 0 -and $A.IosPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MAM-003" -RunContext $RunContext -Domain "Intune App Protection / MAM" -Title "No iOS App Protection policy detected" -Severity "Medium" -Status "Partial" -Observation "No iOS App Protection policy was detected in normalized policy metadata." -Risk "iOS/iPadOS BYOD access may lack app-level data protection." -Recommendation "Validate iOS App Protection coverage for Outlook, Teams, and Microsoft 365 mobile apps." -EvidenceFile "output/normalized/intune-app-protection.normalized.json"
    }

    if ($A.PolicyCount -gt 0 -and $A.AndroidPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MAM-004" -RunContext $RunContext -Domain "Intune App Protection / MAM" -Title "No Android App Protection policy detected" -Severity "Medium" -Status "Partial" -Observation "No Android App Protection policy was detected in normalized policy metadata." -Risk "Android BYOD access may lack app-level data protection." -Recommendation "Validate Android App Protection coverage for Outlook, Teams, and Microsoft 365 mobile apps." -EvidenceFile "output/normalized/intune-app-protection.normalized.json"
    }

    if ($A.PolicyCount -gt 0 -and $A.PinRequiredPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MAM-005" -RunContext $RunContext -Domain "Intune App Protection / MAM" -Title "No App Protection policy requiring PIN detected" -Severity "Low" -Status "Partial" -Observation "No normalized App Protection policy indicated PIN required." -Risk "Mobile app data may be accessible without local app-level access control." -Recommendation "Review App Protection PIN/access requirements." -EvidenceFile "output/normalized/intune-app-protection.normalized.json"
    }

    if ($A.PolicyCount -gt 0 -and $A.SaveAsBlockedPolicyCount -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MAM-006" -RunContext $RunContext -Domain "Intune App Protection / MAM" -Title "No App Protection policy blocking Save As detected" -Severity "Medium" -Status "Partial" -Observation "No normalized App Protection policy indicated Save As blocked." -Risk "Users may be able to save corporate data to unmanaged personal storage locations." -Recommendation "Review data transfer and Save As restrictions in App Protection policies." -EvidenceFile "output/normalized/intune-app-protection.normalized.json"
    }

    return $Findings
}
