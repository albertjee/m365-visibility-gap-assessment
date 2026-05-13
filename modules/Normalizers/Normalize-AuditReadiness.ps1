function Normalize-AuditReadiness {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawAuditData
    )

    if ($null -eq $RawAuditData) {
        $RawAuditData = [pscustomobject]@{
            UnifiedAuditSample = @()
            AdminAuditConfig = $null
            MailboxAuditSample = @()
            SignInSample = @()
            DirectoryAuditSample = @()
        }
    }

    $MailboxAuditRows = foreach ($Mailbox in @($RawAuditData.MailboxAuditSample)) {
        [pscustomobject]@{
            DisplayName = $Mailbox.DisplayName
            UserPrincipalName = $Mailbox.UserPrincipalName
            AuditEnabled = [bool]$Mailbox.AuditEnabled
            AuditLogAgeLimit = [string]$Mailbox.AuditLogAgeLimit
            EvidenceFile = "output/raw/audit-readiness.json"
        }
    }

    $Output = [pscustomobject]@{
        UnifiedAuditSampleCount = @($RawAuditData.UnifiedAuditSample).Count
        SignInSampleCount = @($RawAuditData.SignInSample).Count
        DirectoryAuditSampleCount = @($RawAuditData.DirectoryAuditSample).Count
        MailboxAuditSampleCount = @($MailboxAuditRows).Count
        MailboxAuditDisabledCount = @($MailboxAuditRows | Where-Object AuditEnabled -eq $false).Count
        AdminAuditConfigVisible = ($null -ne $RawAuditData.AdminAuditConfig)
        MailboxAuditRows = @($MailboxAuditRows)
        EvidenceFile = "output/raw/audit-readiness.json"
    }

    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.NormalizedPath "audit-readiness.normalized.json")
    return $Output
}
