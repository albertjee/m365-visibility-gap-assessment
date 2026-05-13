function Invoke-AuthenticationMethodsFindingRules {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$RunContext,[object[]]$NormalizedAuthenticationMethods)

    $Findings = @()
    $Users = @($NormalizedAuthenticationMethods)

    if ($Users.Count -eq 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MFA-000" -RunContext $RunContext -Domain "MFA and Authentication Strength" -Title "No authentication method registration data was collected" -Severity "Informational" -Status "Unknown" -Observation "No authentication method registration records were available to the finding engine." -Risk "The tool cannot determine MFA registration or passwordless capability from the available evidence." -Recommendation "Validate Reports.Read.All permission and licensing, then rerun the collector." -EvidenceFile "output/raw/authentication-methods.json" -PermissionDependency "Reports.Read.All"
        return $Findings
    }

    $NotMfaCapable = @($Users | Where-Object IsMfaCapable -eq $false)
    if ($NotMfaCapable.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MFA-001" -RunContext $RunContext -Domain "MFA and Authentication Strength" -Title "Users are not MFA capable" -Severity "High" -Status "Partial" -Observation "$($NotMfaCapable.Count) user registration records indicate the user is not MFA capable." -Risk "Users that are not MFA capable may not satisfy modern access-control expectations." -Recommendation "Review users not MFA capable and complete registration or exclude disabled/non-interactive accounts from scoring." -EvidenceFile "output/normalized/authentication-methods.normalized.json" -PermissionDependency "Reports.Read.All" -ConsultantNote "MFA registration is not the same as MFA enforcement, but lack of MFA capability is still a material readiness gap."
    }

    $AdminsNotMfa = @($Users | Where-Object { $_.IsAdmin -eq $true -and $_.IsMfaCapable -eq $false })
    if ($AdminsNotMfa.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MFA-002" -RunContext $RunContext -Domain "MFA and Authentication Strength" -Title "Administrative users are not MFA capable" -Severity "Critical" -Status "Partial" -Observation "$($AdminsNotMfa.Count) admin registration records indicate the admin is not MFA capable." -Risk "Administrative users without MFA capability increase identity control-plane compromise risk." -Recommendation "Require strong authentication for all administrative users and validate Conditional Access enforcement." -EvidenceFile "output/normalized/authentication-methods.normalized.json" -PermissionDependency "Reports.Read.All"
    }

    $WeakMethodUsers = @($Users | Where-Object { $_.HasSms -eq $true -or $_.HasVoice -eq $true })
    if ($WeakMethodUsers.Count -gt 0) {
        $Findings += New-M365AssessmentFinding -FindingId "MFA-003" -RunContext $RunContext -Domain "MFA and Authentication Strength" -Title "Weak authentication methods are registered" -Severity "Medium" -Status "Partial" -Observation "$($WeakMethodUsers.Count) user registration records include SMS or voice-style methods." -Risk "SMS and voice methods provide weaker assurance than phishing-resistant methods." -Recommendation "Review authentication method policy and migrate privileged/executive users to phishing-resistant authentication." -EvidenceFile "output/normalized/authentication-methods.normalized.json" -PermissionDependency "Reports.Read.All" -ConsultantNote "MFA enabled is not MFA assurance."
    }

    $PasswordlessCapable = @($Users | Where-Object IsPasswordlessCapable -eq $true)
    if ($Users.Count -gt 0 -and (($PasswordlessCapable.Count / $Users.Count) -lt 0.10)) {
        $Findings += New-M365AssessmentFinding -FindingId "MFA-004" -RunContext $RunContext -Domain "MFA and Authentication Strength" -Title "Passwordless capability appears low" -Severity "Low" -Status "Partial" -Observation "$($PasswordlessCapable.Count) of $($Users.Count) users appear passwordless capable." -Risk "Low passwordless capability may indicate limited readiness for phishing-resistant authentication." -Recommendation "Evaluate FIDO2, Windows Hello for Business, certificate-based authentication, and authentication strengths for privileged and executive users." -EvidenceFile "output/normalized/authentication-methods.normalized.json" -PermissionDependency "Reports.Read.All"
    }

    return $Findings
}
