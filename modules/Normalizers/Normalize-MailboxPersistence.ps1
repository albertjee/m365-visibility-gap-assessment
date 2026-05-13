function Test-M365ExternalAddress {
    param(
        [string]$Value,
        [string[]]$AcceptedDomains = @()
    )

    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }

    $EmailMatches = [regex]::Matches($Value, "[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
    foreach ($Match in $EmailMatches) {
        $Domain = $Match.Groups[1].Value.ToLowerInvariant()
        if ($AcceptedDomains -notcontains $Domain) { return $true }
    }

    return $false
}

function Normalize-MailboxPersistence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawMailboxData,
        [string[]]$AcceptedDomains = @()
    )

    if ($null -eq $RawMailboxData) {
        $RawMailboxData = [pscustomobject]@{
            Mailboxes = @()
            InboxRules = @()
            MailboxPermissions = @()
            RecipientPermissions = @()
        }
    }

    $AcceptedDomains = @($AcceptedDomains | ForEach-Object { ([string]$_).ToLowerInvariant() })

    $MailboxRows = @()
    foreach ($Mailbox in @($RawMailboxData.Mailboxes)) {
        $ForwardingAddress = [string]$Mailbox.ForwardingAddress
        $ForwardingSmtpAddress = [string]$Mailbox.ForwardingSmtpAddress
        $GrantSendOnBehalfTo = @($Mailbox.GrantSendOnBehalfTo)

        $MailboxRows += [pscustomobject]@{
            DisplayName = $Mailbox.DisplayName
            UserPrincipalName = $Mailbox.UserPrincipalName
            PrimarySmtpAddress = [string]$Mailbox.PrimarySmtpAddress
            RecipientTypeDetails = [string]$Mailbox.RecipientTypeDetails
            ForwardingAddress = $ForwardingAddress
            ForwardingSmtpAddress = $ForwardingSmtpAddress
            HasForwarding = (-not [string]::IsNullOrWhiteSpace($ForwardingAddress) -or -not [string]::IsNullOrWhiteSpace($ForwardingSmtpAddress))
            ExternalForwardingDetected = (Test-M365ExternalAddress -Value "$ForwardingAddress $ForwardingSmtpAddress" -AcceptedDomains $AcceptedDomains)
            DeliverToMailboxAndForward = [bool]$Mailbox.DeliverToMailboxAndForward
            SendOnBehalfCount = $GrantSendOnBehalfTo.Count
            SendOnBehalfTo = ($GrantSendOnBehalfTo -join ";")
            HiddenFromAddressListsEnabled = [bool]$Mailbox.HiddenFromAddressListsEnabled
            EvidenceFile = "output/raw/mailbox-persistence.json"
        }
    }

    $RuleRows = @()
    foreach ($Rule in @($RawMailboxData.InboxRules)) {
        $ForwardTargets = @()
        $ForwardTargets += @($Rule.ForwardTo)
        $ForwardTargets += @($Rule.ForwardAsAttachmentTo)
        $ForwardTargets += @($Rule.RedirectTo)
        $ForwardTargetText = ($ForwardTargets -join ";")

        $RuleRows += [pscustomobject]@{
            MailboxOwnerId = [string]$Rule.MailboxOwnerId
            RuleName = [string]$Rule.Name
            Enabled = [bool]$Rule.Enabled
            Priority = $Rule.Priority
            ForwardTo = (@($Rule.ForwardTo) -join ";")
            ForwardAsAttachmentTo = (@($Rule.ForwardAsAttachmentTo) -join ";")
            RedirectTo = (@($Rule.RedirectTo) -join ";")
            HasForwardOrRedirect = (-not [string]::IsNullOrWhiteSpace($ForwardTargetText))
            ExternalForwardOrRedirect = (Test-M365ExternalAddress -Value $ForwardTargetText -AcceptedDomains $AcceptedDomains)
            DeleteMessage = [bool]$Rule.DeleteMessage
            MoveToFolder = [string]$Rule.MoveToFolder
            MarkAsRead = [bool]$Rule.MarkAsRead
            StopProcessingRules = [bool]$Rule.StopProcessingRules
            Description = [string]$Rule.Description
            EvidenceFile = "output/raw/mailbox-persistence.json"
        }
    }

    $FullAccessRows = @()
    foreach ($Perm in @($RawMailboxData.MailboxPermissions)) {
        $Rights = (@($Perm.AccessRights) -join ";")
        if ($Rights -match "FullAccess") {
            $FullAccessRows += [pscustomobject]@{
                Identity = [string]$Perm.Identity
                User = [string]$Perm.User
                AccessRights = $Rights
                Deny = [bool]$Perm.Deny
                EvidenceFile = "output/raw/mailbox-persistence.json"
            }
        }
    }

    $SendAsRows = @()
    foreach ($Perm in @($RawMailboxData.RecipientPermissions)) {
        $Rights = (@($Perm.AccessRights) -join ";")
        if ($Rights -match "SendAs") {
            $SendAsRows += [pscustomobject]@{
                Identity = [string]$Perm.Identity
                Trustee = [string]$Perm.Trustee
                AccessRights = $Rights
                Deny = [bool]$Perm.Deny
                EvidenceFile = "output/raw/mailbox-persistence.json"
            }
        }
    }

    $Output = [pscustomobject]@{
        MailboxRows = $MailboxRows
        InboxRuleRows = $RuleRows
        FullAccessRows = $FullAccessRows
        SendAsRows = $SendAsRows
    }

    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.NormalizedPath "mailbox-persistence.normalized.json")
    return $Output
}
