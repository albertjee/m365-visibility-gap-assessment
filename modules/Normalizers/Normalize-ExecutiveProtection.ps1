function Normalize-ExecutiveProtection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawExecutiveData,
        [object[]]$NormalizedAuthenticationMethods = @(),
        [object]$NormalizedMailboxPersistence = $null,
        [object]$NormalizedOAuthConsent = $null,
        [object[]]$NormalizedConditionalAccess = @()
    )

    if ($null -eq $RawExecutiveData) {
        $RawExecutiveData = [pscustomobject]@{
            ExecutiveGroupName = ""
            ExecutiveGroup = $null
            ExecutiveGroupMembers = @()
            TitleCandidates = @()
        }
    }

    $GroupMembers = @($RawExecutiveData.ExecutiveGroupMembers)
    $TitleCandidates = @($RawExecutiveData.TitleCandidates)

    $ExecById = @{}
    foreach ($User in ($GroupMembers + $TitleCandidates)) {
        if ($User -and $User.id -and -not $ExecById.ContainsKey([string]$User.id)) {
            $ExecById[[string]$User.id] = $User
        }
    }

    $AuthById = @{}
    foreach ($Auth in @($NormalizedAuthenticationMethods)) {
        if ($Auth.UserId) { $AuthById[[string]$Auth.UserId] = $Auth }
    }

    $MailboxRows = @()
    $RuleRows = @()
    if ($NormalizedMailboxPersistence) {
        $MailboxRows = @($NormalizedMailboxPersistence.MailboxRows)
        $RuleRows = @($NormalizedMailboxPersistence.InboxRuleRows)
    }

    $OAuthRows = @()
    if ($NormalizedOAuthConsent) {
        $OAuthRows = @($NormalizedOAuthConsent.OAuthGrantRows)
    }

    $EnabledCAPolicies = @($NormalizedConditionalAccess | Where-Object State -eq "enabled")
    $AllUserCAPolicies = @($EnabledCAPolicies | Where-Object AppliesToAllUsers -eq $true)

    $ScoreRows = @()
    foreach ($UserId in $ExecById.Keys) {
        $User = $ExecById[$UserId]
        $Upn = [string]$User.userPrincipalName
        $Auth = $AuthById[$UserId]

        $Mailbox = @($MailboxRows | Where-Object {
            $_.UserPrincipalName -eq $Upn -or $_.PrimarySmtpAddress -eq $Upn
        } | Select-Object -First 1)

        $Rules = @($RuleRows | Where-Object { [string]$_.MailboxOwnerId -match [regex]::Escape($Upn) })
        $ExecutiveOAuthGrants = @($OAuthRows | Where-Object { $_.PrincipalId -eq $UserId })

        $WeakAuth = if ($Auth) { ($Auth.HasSms -or $Auth.HasVoice) } else { $false }
        $MfaCapable = if ($Auth) { [bool]$Auth.IsMfaCapable } else { $false }
        $Passwordless = if ($Auth) { [bool]$Auth.IsPasswordlessCapable } else { $false }

        $RiskPoints = 0
        $RiskReasons = @()

        if (-not $Auth) { $RiskPoints += 15; $RiskReasons += "No authentication method registration evidence" }
        elseif (-not $MfaCapable) { $RiskPoints += 30; $RiskReasons += "Not MFA capable" }

        if ($WeakAuth) { $RiskPoints += 15; $RiskReasons += "Weak MFA method registered" }
        if (-not $Passwordless) { $RiskPoints += 5; $RiskReasons += "Not passwordless capable" }

        if ($Mailbox -and $Mailbox.ExternalForwardingDetected) { $RiskPoints += 30; $RiskReasons += "External mailbox forwarding" }
        if (@($Rules | Where-Object ExternalForwardOrRedirect -eq $true).Count -gt 0) { $RiskPoints += 30; $RiskReasons += "External inbox forwarding rule" }
        if ($ExecutiveOAuthGrants.Count -gt 0) {
            $HighRiskGrants = @($ExecutiveOAuthGrants | Where-Object HighRiskScopeCount -gt 0)
            if ($HighRiskGrants.Count -gt 0) { $RiskPoints += 25; $RiskReasons += "High-risk OAuth grants" }
        }
        if ($AllUserCAPolicies.Count -eq 0) { $RiskPoints += 15; $RiskReasons += "No obvious all-user enabled CA coverage" }

        $Score = if ($RiskPoints -ge 60) { "High Risk" } elseif ($RiskPoints -ge 30) { "Partial" } else { "Lower Observed Risk" }

        $ScoreRows += [pscustomobject]@{
            UserId = $UserId
            DisplayName = $User.displayName
            UserPrincipalName = $Upn
            JobTitle = $User.jobTitle
            Department = $User.department
            AccountEnabled = [bool]$User.accountEnabled
            Source = if (@($GroupMembers | Where-Object id -eq $UserId).Count -gt 0) { "ExecutiveGroup" } else { "TitleCandidate" }
            HasAuthEvidence = [bool]$Auth
            IsMfaCapable = $MfaCapable
            IsPasswordlessCapable = $Passwordless
            HasWeakAuthMethod = $WeakAuth
            ExternalMailboxForwarding = if ($Mailbox) { [bool]$Mailbox.ExternalForwardingDetected } else { $false }
            ExternalInboxForwardingRuleCount = @($Rules | Where-Object ExternalForwardOrRedirect -eq $true).Count
            HighRiskOAuthGrantCount = @($ExecutiveOAuthGrants | Where-Object HighRiskScopeCount -gt 0).Count
            AllUserCAPolicyCount = $AllUserCAPolicies.Count
            RiskPoints = $RiskPoints
            Score = $Score
            RiskReasons = ($RiskReasons -join "; ")
            EvidenceFile = "output/normalized/executive-protection.normalized.json"
        }
    }

    $Output = [pscustomobject]@{
        ExecutiveGroupName = $RawExecutiveData.ExecutiveGroupName
        ExecutiveGroupFound = [bool]$RawExecutiveData.ExecutiveGroup
        ExecutiveCount = $ScoreRows.Count
        HighRiskExecutiveCount = @($ScoreRows | Where-Object Score -eq "High Risk").Count
        PartialExecutiveCount = @($ScoreRows | Where-Object Score -eq "Partial").Count
        ScoreRows = @($ScoreRows)
    }

    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.NormalizedPath "executive-protection.normalized.json")
    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.ReportsPath "executive-scorecard.json")
    return $Output
}
