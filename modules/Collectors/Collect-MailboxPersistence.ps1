function Collect-MailboxPersistence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipExchangeConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "MailboxPersistence" `
        -RequiredPermissions @("Exchange Online read permissions")

    try {
        if ($SkipExchangeConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because Exchange connection was skipped."
        }
        else {
            $Mailboxes = @()
            $InboxRules = @()
            $MailboxPermissions = @()
            $RecipientPermissions = @()

            try {
                $Mailboxes = @(Get-Mailbox -ResultSize Unlimited |
                    Select-Object DisplayName,UserPrincipalName,PrimarySmtpAddress,RecipientTypeDetails,ForwardingAddress,ForwardingSmtpAddress,DeliverToMailboxAndForward,GrantSendOnBehalfTo,HiddenFromAddressListsEnabled,WhenCreated)
            }
            catch {
                $Result.Warnings += "Get-Mailbox failed: $($_.Exception.Message)"
            }

            if ($Config.MailboxCollectionLimit -gt 0) {
                $Mailboxes = @($Mailboxes | Select-Object -First $Config.MailboxCollectionLimit)
                $Result.Warnings += "MailboxCollectionLimit applied: $($Config.MailboxCollectionLimit)"
            }

            foreach ($Mailbox in $Mailboxes) {
                $Identity = [string]$Mailbox.PrimarySmtpAddress
                if ([string]::IsNullOrWhiteSpace($Identity)) { $Identity = [string]$Mailbox.UserPrincipalName }
                if ([string]::IsNullOrWhiteSpace($Identity)) { continue }

                if ($Config.CollectInboxRules) {
                    try {
                        $Rules = @(Get-InboxRule -Mailbox $Identity -ErrorAction Stop |
                            Select-Object MailboxOwnerId,Name,Enabled,Priority,ForwardTo,ForwardAsAttachmentTo,RedirectTo,DeleteMessage,MoveToFolder,MarkAsRead,StopProcessingRules,Description)
                        $InboxRules += $Rules
                    }
                    catch {
                        $Result.Warnings += "Get-InboxRule failed for $Identity`: $($_.Exception.Message)"
                    }
                }

                try {
                    $Perms = @(Get-MailboxPermission -Identity $Identity -ErrorAction Stop |
                        Where-Object { $_.IsInherited -eq $false -and $_.User -notmatch "NT AUTHORITY|S-1-5-10" } |
                        Select-Object Identity,User,AccessRights,IsInherited,Deny)
                    $MailboxPermissions += $Perms
                }
                catch {
                    $Result.Warnings += "Get-MailboxPermission failed for $Identity`: $($_.Exception.Message)"
                }

                try {
                    $RecipPerms = @(Get-RecipientPermission -Identity $Identity -ErrorAction Stop |
                        Where-Object { $_.Trustee -notmatch "NT AUTHORITY|S-1-5-10" } |
                        Select-Object Identity,Trustee,AccessRights,IsInherited,Deny)
                    $RecipientPermissions += $RecipPerms
                }
                catch {
                    $Result.Warnings += "Get-RecipientPermission failed for $Identity`: $($_.Exception.Message)"
                }
            }

            $Result.Data = [ordered]@{
                Mailboxes = $Mailboxes
                InboxRules = $InboxRules
                MailboxPermissions = $MailboxPermissions
                RecipientPermissions = $RecipientPermissions
            }

            $Result.CollectorState = if ($Result.Warnings.Count -gt 0) { "CompletedWithWarnings" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Mailbox persistence collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "mailbox-persistence.json")
    return $Result
}
