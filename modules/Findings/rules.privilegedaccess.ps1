function Invoke-PrivilegedAccessFindingRules {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$RunContext,[object]$NormalizedPrivilegedAccess)

    $Findings = @()
    $Active = @($NormalizedPrivilegedAccess.ActiveAssignments)
    $Eligible = @($NormalizedPrivilegedAccess.EligibleAssignments)

    $GlobalAdmins = @($Active | Where-Object IsGlobalAdmin -eq $true)
    if ($GlobalAdmins.Count -gt 5) {
        $Findings += New-M365AssessmentFinding -FindingId "PRIV-001" -RunContext $RunContext -Domain "Privileged Access" -Title "Global Administrator count is high" -Severity "High" -Status "Partial" -Observation "$($GlobalAdmins.Count) active Global Administrator assignments were found." -Risk "Excessive Global Administrator assignments increase tenant-wide blast radius." -Recommendation "Reduce standing Global Administrator assignments and use least-privilege roles with PIM where licensed." -EvidenceFile "output/normalized/privileged-access.normalized.json" -PermissionDependency "RoleManagement.Read.Directory"
    }

    $CriticalStanding = @($Active | Where-Object IsCriticalRole -eq $true)
    if ($CriticalStanding.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PRIV-002" -RunContext $RunContext -Domain "Privileged Access" -Title "Standing privileged role assignments exist" -Severity "Medium" -Status "Partial" -Observation "$($CriticalStanding.Count) active assignments exist for configured critical roles." -Risk "Standing privilege represents standing blast radius." -Recommendation "Review whether these assignments should be eligible through PIM instead of permanently active." -EvidenceFile "output/normalized/privileged-access.normalized.json" -PermissionDependency "RoleManagement.Read.Directory" -ConsultantNote "PIM eligibility without governance is deferred privilege; standing assignment is immediate privilege."
    }

    if ($Eligible.Count -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "PRIV-003" -RunContext $RunContext -Domain "Privileged Access" -Title "PIM eligibility was not visible" -Severity "Informational" -Status "Unknown" -Observation "No role eligibility schedule records were normalized." -Risk "The tool cannot determine whether PIM eligibility is deployed or visible with current permissions/licensing." -Recommendation "Validate Entra ID P2 licensing, permissions, and PIM configuration." -EvidenceFile "output/raw/privileged-access.json" -LicenseDependency "Entra ID P2 may be required for PIM visibility" -PermissionDependency "RoleManagement.Read.Directory"
    }

    return $Findings
}
