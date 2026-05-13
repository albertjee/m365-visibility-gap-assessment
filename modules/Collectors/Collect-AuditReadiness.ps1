function Collect-AuditReadiness {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipGraphConnect,
        [switch]$SkipExchangeConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "AuditReadiness" `
        -RequiredPermissions @("AuditLog.Read.All","Exchange Online audit read permissions")

    try {
        $UnifiedAuditSample = @()
        $AdminAuditConfig = $null
        $MailboxAuditSample = @()
        $SignInSample = @()
        $DirectoryAuditSample = @()

        if (-not $SkipExchangeConnect) {
            try {
                $StartDate = (Get-Date).ToUniversalTime().AddHours(-1 * [int]$Config.AuditSampleLookbackHours)
                $EndDate = (Get-Date).ToUniversalTime()
                $UnifiedAuditSample = @(Search-UnifiedAuditLog -StartDate $StartDate -EndDate $EndDate -ResultSize ([int]$Config.AuditSampleResultSize))
            }
            catch {
                $Result.Warnings += "Search-UnifiedAuditLog failed: $($_.Exception.Message)"
            }

            try { $AdminAuditConfig = Get-AdminAuditLogConfig } catch { $Result.Warnings += "Get-AdminAuditLogConfig failed: $($_.Exception.Message)" }

            try {
                $MailboxAuditSample = @(Get-Mailbox -ResultSize 50 | Select-Object DisplayName,UserPrincipalName,AuditEnabled,AuditLogAgeLimit)
            }
            catch {
                $Result.Warnings += "Mailbox audit sample failed: $($_.Exception.Message)"
            }
        }
        else {
            $Result.Warnings += "Exchange connection skipped; unified audit, admin audit, and mailbox audit checks were not collected."
        }

        if (-not $SkipGraphConnect) {
            try {
                $Lookback = (Get-Date).ToUniversalTime().AddHours(-1 * [int]$Config.AuditSampleLookbackHours).ToString("yyyy-MM-ddTHH:mm:ssZ")
                $SignInUri = "https://graph.microsoft.com/v1.0/auditLogs/signIns?`$top=$($Config.AuditSampleResultSize)&`$filter=createdDateTime ge $Lookback"
                $SignInResult = Invoke-M365GraphPagedRequest -Uri $SignInUri -MaxRetries $Config.MaxGraphRetries -RetryBaseSeconds $Config.GraphRetryBaseSeconds -PilotCollectionLimit ([int]$Config.AuditSampleResultSize)
                $SignInSample = $SignInResult.Data
            }
            catch {
                $Result.Warnings += "Graph sign-in audit sample failed: $($_.Exception.Message)"
            }

            try {
                $Lookback = (Get-Date).ToUniversalTime().AddHours(-1 * [int]$Config.AuditSampleLookbackHours).ToString("yyyy-MM-ddTHH:mm:ssZ")
                $DirectoryUri = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?`$top=$($Config.AuditSampleResultSize)&`$filter=activityDateTime ge $Lookback"
                $DirectoryResult = Invoke-M365GraphPagedRequest -Uri $DirectoryUri -MaxRetries $Config.MaxGraphRetries -RetryBaseSeconds $Config.GraphRetryBaseSeconds -PilotCollectionLimit ([int]$Config.AuditSampleResultSize)
                $DirectoryAuditSample = $DirectoryResult.Data
            }
            catch {
                $Result.Warnings += "Graph directory audit sample failed: $($_.Exception.Message)"
            }
        }
        else {
            $Result.Warnings += "Graph connection skipped; sign-in and directory audit checks were not collected."
        }

        $Result.Data = [ordered]@{
            UnifiedAuditSample = $UnifiedAuditSample
            AdminAuditConfig = $AdminAuditConfig
            MailboxAuditSample = $MailboxAuditSample
            SignInSample = $SignInSample
            DirectoryAuditSample = $DirectoryAuditSample
        }

        $Result.CollectorState = if ($Result.Warnings.Count -gt 0) { "CompletedWithWarnings" } else { "Completed" }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Audit readiness collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "audit-readiness.json")
    return $Result
}
