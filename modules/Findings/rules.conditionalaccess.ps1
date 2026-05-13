function Invoke-ConditionalAccessFindingRules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [object[]]$NormalizedPolicies
    )

    $Findings = @()

    if (-not $NormalizedPolicies -or $NormalizedPolicies.Count -eq 0) {
        $Findings += New-M365AssessmentFinding `
            -FindingId "CA-000" `
            -RunContext $RunContext `
            -Domain "Conditional Access" `
            -Title "No Conditional Access policies were found" `
            -Severity "High" `
            -Status "Missing" `
            -Observation "No Conditional Access policies were returned by the collector." `
            -Risk "The tenant may lack enforceable identity control-plane policy coverage." `
            -Recommendation "Validate licensing and permissions, then implement a baseline Conditional Access architecture." `
            -EvidenceFile "output/raw/conditional-access.json" `
            -PermissionDependency "Policy.Read.All" `
            -ConsultantNote "Configured identity controls cannot be assumed if policies are absent or not visible."

        return $Findings
    }

    foreach ($Policy in $NormalizedPolicies) {
        if ($Policy.State -eq "enabledForReportingButNotEnforced") {
            $Findings += New-M365AssessmentFinding `
                -FindingId "CA-001" `
                -RunContext $RunContext `
                -Domain "Conditional Access" `
                -Title "Conditional Access policy is in report-only mode" `
                -Severity "High" `
                -Status "Visibility Only" `
                -Observation "The policy '$($Policy.PolicyName)' is configured in report-only mode." `
                -Risk "Report-only Conditional Access policies do not enforce access decisions." `
                -Recommendation "Validate policy impact and move the policy to enabled state when ready." `
                -EvidenceSummary "Policy state: $($Policy.State)" `
                -EvidenceFile $Policy.EvidenceFile `
                -EvidenceObjectId $Policy.PolicyId `
                -PermissionDependency "Policy.Read.All" `
                -ConsultantNote "Report-only mode is useful for validation but should not be presented as active protection."
        }

        if ($Policy.State -eq "disabled") {
            $Findings += New-M365AssessmentFinding `
                -FindingId "CA-002" `
                -RunContext $RunContext `
                -Domain "Conditional Access" `
                -Title "Conditional Access policy is disabled" `
                -Severity "Medium" `
                -Status "Missing" `
                -Observation "The policy '$($Policy.PolicyName)' exists but is disabled." `
                -Risk "Disabled policies provide no enforcement or visibility." `
                -Recommendation "Confirm whether this policy is obsolete or should be re-enabled after validation." `
                -EvidenceSummary "Policy state: $($Policy.State)" `
                -EvidenceFile $Policy.EvidenceFile `
                -EvidenceObjectId $Policy.PolicyId `
                -PermissionDependency "Policy.Read.All"
        }

        if ($Policy.State -eq "enabled" -and $Policy.SessionControlsPresent -eq $false) {
            $Findings += New-M365AssessmentFinding `
                -FindingId "CA-003" `
                -RunContext $RunContext `
                -Domain "Conditional Access" `
                -Title "Enabled Conditional Access policy has no session controls" `
                -Severity "Low" `
                -Status "Partial" `
                -Observation "The policy '$($Policy.PolicyName)' is enabled but does not appear to define session controls." `
                -Risk "MFA may protect initial authentication, but weak session controls can increase persistence risk after token theft or device compromise." `
                -Recommendation "Review whether sign-in frequency, persistent browser session controls, or app-enforced restrictions are appropriate for this policy." `
                -EvidenceSummary "SessionControlsPresent: False" `
                -EvidenceFile $Policy.EvidenceFile `
                -EvidenceObjectId $Policy.PolicyId `
                -PermissionDependency "Policy.Read.All" `
                -ConsultantNote "MFA protects the front door. Session controls determine how long an attacker can stay inside."
        }

        if ($Policy.ExclusionCount -ge 5) {
            $Findings += New-M365AssessmentFinding `
                -FindingId "CA-004" `
                -RunContext $RunContext `
                -Domain "Conditional Access" `
                -Title "Conditional Access policy has broad exclusions" `
                -Severity "Medium" `
                -Status "Bypass Exposure" `
                -Observation "The policy '$($Policy.PolicyName)' has $($Policy.ExclusionCount) user, group, role, or app exclusions." `
                -Risk "Large exclusion sets can erode Conditional Access intent and create unmanaged bypass paths." `
                -Recommendation "Review exclusions for owner, justification, expiration date, and compensating control." `
                -EvidenceSummary "ExclusionCount: $($Policy.ExclusionCount)" `
                -EvidenceFile $Policy.EvidenceFile `
                -EvidenceObjectId $Policy.PolicyId `
                -PermissionDependency "Policy.Read.All" `
                -ConsultantNote "Every Conditional Access exclusion is identity debt until governed."
        }
    }

    $EnabledPolicies = @($NormalizedPolicies | Where-Object State -eq "enabled")
    $EnabledMfaPolicies = @($EnabledPolicies | Where-Object UsesMfa -eq $true)

    if ($EnabledMfaPolicies.Count -eq 0) {
        $Findings += New-M365AssessmentFinding `
            -FindingId "CA-010" `
            -RunContext $RunContext `
            -Domain "Conditional Access" `
            -Title "No enabled Conditional Access MFA policy was detected" `
            -Severity "High" `
            -Status "Missing" `
            -Observation "No enabled Conditional Access policy was normalized with an MFA grant control." `
            -Risk "MFA may not be consistently enforced through Conditional Access." `
            -Recommendation "Validate MFA enforcement model and implement baseline MFA coverage through Conditional Access or authentication strengths." `
            -EvidenceFile "output/normalized/conditional-access.normalized.json" `
            -PermissionDependency "Policy.Read.All" `
            -ConsultantNote "MFA registration is not the same as Conditional Access enforcement."
    }

    $LegacyBlockCandidates = @($EnabledPolicies | Where-Object {
        $_.GrantControls -match "block" -and $_.ClientAppTypes -match "exchangeActiveSync|other"
    })

    if ($LegacyBlockCandidates.Count -eq 0) {
        $Findings += New-M365AssessmentFinding `
            -FindingId "CA-011" `
            -RunContext $RunContext `
            -Domain "Conditional Access" `
            -Title "No obvious enabled legacy authentication block policy was detected" `
            -Severity "High" `
            -Status "Missing" `
            -Observation "No enabled Conditional Access policy was normalized as blocking legacy client app types." `
            -Risk "Legacy authentication can bypass modern MFA and Conditional Access controls." `
            -Recommendation "Validate Exchange authentication policies, SMTP AUTH settings, and Conditional Access legacy client blocking." `
            -EvidenceFile "output/normalized/conditional-access.normalized.json" `
            -PermissionDependency "Policy.Read.All" `
            -ConsultantNote "Legacy authentication is not closed until every protocol path is closed."
    }

    return $Findings
}
