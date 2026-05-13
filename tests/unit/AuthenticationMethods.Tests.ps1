Describe "Authentication Methods finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.authenticationmethods.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates unknown finding when no auth method data exists" {
        $Findings = Invoke-AuthenticationMethodsFindingRules -RunContext $RunContext -NormalizedAuthenticationMethods @()
        $Findings[0].FindingId | Should -Be "MFA-000"
    }

    It "Creates finding for users not MFA capable" {
        $Users = @([pscustomobject]@{
            UserId="u1"; UserPrincipalName="a@contoso.com"; IsMfaCapable=$false; IsAdmin=$false; HasSms=$false; HasVoice=$false; IsPasswordlessCapable=$false
        })
        $Findings = Invoke-AuthenticationMethodsFindingRules -RunContext $RunContext -NormalizedAuthenticationMethods $Users
        ($Findings | Where-Object FindingId -eq "MFA-001").Severity | Should -Be "High"
    }

    It "Creates critical finding for admin not MFA capable" {
        $Users = @([pscustomobject]@{
            UserId="u2"; UserPrincipalName="admin@contoso.com"; IsMfaCapable=$false; IsAdmin=$true; HasSms=$false; HasVoice=$false; IsPasswordlessCapable=$false
        })
        $Findings = Invoke-AuthenticationMethodsFindingRules -RunContext $RunContext -NormalizedAuthenticationMethods $Users
        ($Findings | Where-Object FindingId -eq "MFA-002").Severity | Should -Be "Critical"
    }
}
