function Collect-BreakGlassReadiness {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$RunContext,[Parameter(Mandatory)][object]$Config,[switch]$SkipGraphConnect)

    $Result = New-CollectorResult -CollectorName "BreakGlassReadiness" -RequiredPermissions @("User.Read.All","AuditLog.Read.All","RoleManagement.Read.Directory","Policy.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        }
        else {
            $ConfiguredUpns = @($Config.BreakGlassUserPrincipalNames)
            $Accounts = @()
            $SignIns = @()

            foreach ($Upn in $ConfiguredUpns) {
                if ([string]::IsNullOrWhiteSpace($Upn)) { continue }

                $EncodedUpn = $Upn.Replace("'","''")
                $UserUri = "https://graph.microsoft.com/v1.0/users?`$filter=userPrincipalName eq '$EncodedUpn'&`$select=id,displayName,userPrincipalName,onPremisesSyncEnabled,accountEnabled,createdDateTime,userType"
                $UserResult = Invoke-M365GraphPagedRequest -Uri $UserUri -MaxRetries $Config.MaxGraphRetries -RetryBaseSeconds $Config.GraphRetryBaseSeconds
                $Accounts += $UserResult.Data

                $Lookback = (Get-Date).ToUniversalTime().AddDays(-1 * [int]$Config.LookbackDays).ToString("yyyy-MM-ddTHH:mm:ssZ")
                $SigninUri = "https://graph.microsoft.com/v1.0/auditLogs/signIns?`$filter=userPrincipalName eq '$EncodedUpn' and createdDateTime ge $Lookback"
                try {
                    $SigninResult = Invoke-M365GraphPagedRequest -Uri $SigninUri -MaxRetries $Config.MaxGraphRetries -RetryBaseSeconds $Config.GraphRetryBaseSeconds -PilotCollectionLimit 50
                    $SignIns += $SigninResult.Data
                }
                catch {
                    $Result.Warnings += "Could not collect sign-ins for $Upn`: $($_.Exception.Message)"
                }
            }

            $Result.Data = [ordered]@{
                ConfiguredUserPrincipalNames = $ConfiguredUpns
                Accounts = $Accounts
                RecentSignIns = $SignIns
            }

            $Result.CollectorState = "Completed"
            if ($ConfiguredUpns.Count -eq 0) {
                $Result.Warnings += "No break-glass UPNs configured in assessment config."
            }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Break-glass collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "breakglass-readiness.json")
    return $Result
}
