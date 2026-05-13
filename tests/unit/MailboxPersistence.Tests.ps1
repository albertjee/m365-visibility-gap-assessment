Describe "Mailbox persistence finding rules" {
    BeforeAll {
        . "$PSScriptRoot\..\..\modules\Findings\New-M365AssessmentFinding.ps1"
        . "$PSScriptRoot\..\..\modules\Findings\rules.mailboxpersistence.ps1"
        $RunContext = [pscustomobject]@{ AssessmentRunId = "TEST-RUN" }
    }

    It "Creates critical finding for external mailbox forwarding" {
        $Norm = [pscustomobject]@{
            MailboxRows = @(
                [pscustomobject]@{
                    ExternalForwardingDetected=$true
                    HasForwarding=$true
                    DeliverToMailboxAndForward=$false
                    SendOnBehalfCount=0
                }
            )
            InboxRuleRows = @()
            FullAccessRows = @()
            SendAsRows = @()
        }
        $Findings = Invoke-MailboxPersistenceFindingRules -RunContext $RunContext -NormalizedMailboxPersistence $Norm
        ($Findings | Where-Object FindingId -eq "MBX-001").Severity | Should -Be "Critical"
    }

    It "Creates critical finding for external inbox forwarding rule" {
        $Norm = [pscustomobject]@{
            MailboxRows = @()
            InboxRuleRows = @(
                [pscustomobject]@{
                    Enabled=$true
                    ExternalForwardOrRedirect=$true
                    DeleteMessage=$false
                    MoveToFolder=""
                    MarkAsRead=$false
                }
            )
            FullAccessRows = @()
            SendAsRows = @()
        }
        $Findings = Invoke-MailboxPersistenceFindingRules -RunContext $RunContext -NormalizedMailboxPersistence $Norm
        ($Findings | Where-Object FindingId -eq "MBX-003").Severity | Should -Be "Critical"
    }

    It "Creates high finding for SendAs rights" {
        $Norm = [pscustomobject]@{
            MailboxRows = @()
            InboxRuleRows = @()
            FullAccessRows = @()
            SendAsRows = @([pscustomobject]@{ Identity="ceo"; Trustee="delegate"; AccessRights="SendAs" })
        }
        $Findings = Invoke-MailboxPersistenceFindingRules -RunContext $RunContext -NormalizedMailboxPersistence $Norm
        ($Findings | Where-Object FindingId -eq "MBX-006").Severity | Should -Be "High"
    }

    It "Creates medium finding for FullAccess delegation" {
        $Norm = [pscustomobject]@{
            MailboxRows = @()
            InboxRuleRows = @()
            FullAccessRows = @([pscustomobject]@{ Identity="ceo"; User="delegate"; AccessRights="FullAccess" })
            SendAsRows = @()
        }
        $Findings = Invoke-MailboxPersistenceFindingRules -RunContext $RunContext -NormalizedMailboxPersistence $Norm
        ($Findings | Where-Object FindingId -eq "MBX-005").Severity | Should -Be "Medium"
    }
}
