Describe "Email authentication finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.emailauthentication.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates high finding when SPF is missing" {
        $Rows = @([pscustomobject]@{
            DomainName="contoso.com"; SpfPresent=$false; SpfHardFail=$false; DkimConfigPresent=$true; DkimEnabled=$true; DmarcPresent=$true; DmarcPolicy="reject"; DmarcPct="100"; DmarcRua="mailto:dmarc@contoso.com"; EvidenceFile="x"
        })
        $Findings = Invoke-EmailAuthenticationFindingRules -RunContext $RunContext -NormalizedEmailAuthentication $Rows
        ($Findings | Where-Object FindingId -eq "EMAILAUTH-001").Severity | Should -Be "High"
    }

    It "Creates visibility-only finding for DMARC p=none" {
        $Rows = @([pscustomobject]@{
            DomainName="contoso.com"; SpfPresent=$true; SpfHardFail=$true; DkimConfigPresent=$true; DkimEnabled=$true; DmarcPresent=$true; DmarcPolicy="none"; DmarcPct="100"; DmarcRua="mailto:dmarc@contoso.com"; EvidenceFile="x"
        })
        $Findings = Invoke-EmailAuthenticationFindingRules -RunContext $RunContext -NormalizedEmailAuthentication $Rows
        ($Findings | Where-Object FindingId -eq "EMAILAUTH-005").Status | Should -Be "Visibility Only"
    }

    It "Creates high finding when DKIM is disabled" {
        $Rows = @([pscustomobject]@{
            DomainName="contoso.com"; SpfPresent=$true; SpfHardFail=$true; DkimConfigPresent=$true; DkimEnabled=$false; DmarcPresent=$true; DmarcPolicy="reject"; DmarcPct="100"; DmarcRua="mailto:dmarc@contoso.com"; EvidenceFile="x"
        })
        $Findings = Invoke-EmailAuthenticationFindingRules -RunContext $RunContext -NormalizedEmailAuthentication $Rows
        ($Findings | Where-Object FindingId -eq "EMAILAUTH-003").Severity | Should -Be "High"
    }
}
