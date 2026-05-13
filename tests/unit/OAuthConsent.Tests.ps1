Describe "OAuth consent finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.oauthconsent.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates finding when user consent appears allowed" {
        $Norm = [pscustomobject]@{
            UserConsentAppearsAllowed = $true
            OAuthGrantRows = @()
            ServicePrincipalRows = @()
        }
        $Findings = Invoke-OAuthConsentFindingRules -RunContext $RunContext -NormalizedOAuthConsent $Norm
        ($Findings | Where-Object FindingId -eq "OAUTH-001").Severity | Should -Be "Medium"
    }

    It "Creates high finding for high-risk OAuth scopes" {
        $Norm = [pscustomobject]@{
            UserConsentAppearsAllowed = $false
            OAuthGrantRows = @(
                [pscustomobject]@{
                    HighRiskScopeCount = 2
                    HighRiskScopes = "Mail.Read;offline_access"
                    HasOfflineAccess = $true
                    IsPublisherVerified = $true
                }
            )
            ServicePrincipalRows = @()
        }
        $Findings = Invoke-OAuthConsentFindingRules -RunContext $RunContext -NormalizedOAuthConsent $Norm
        ($Findings | Where-Object FindingId -eq "OAUTH-002").Severity | Should -Be "High"
    }

    It "Creates high finding for high-risk grants to unverified publisher apps" {
        $Norm = [pscustomobject]@{
            UserConsentAppearsAllowed = $false
            OAuthGrantRows = @(
                [pscustomobject]@{
                    HighRiskScopeCount = 1
                    HighRiskScopes = "Files.Read.All"
                    HasOfflineAccess = $false
                    IsPublisherVerified = $false
                }
            )
            ServicePrincipalRows = @()
        }
        $Findings = Invoke-OAuthConsentFindingRules -RunContext $RunContext -NormalizedOAuthConsent $Norm
        ($Findings | Where-Object FindingId -eq "OAUTH-004").Severity | Should -Be "High"
    }
}
