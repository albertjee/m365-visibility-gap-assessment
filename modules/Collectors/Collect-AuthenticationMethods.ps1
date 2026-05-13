function Collect-AuthenticationMethods {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$RunContext,[Parameter(Mandatory)][object]$Config,[switch]$SkipGraphConnect)

    $Result = New-CollectorResult -CollectorName "AuthenticationMethods" -RequiredPermissions @("Reports.Read.All","Policy.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        }
        else {
            $Registration = Invoke-M365GraphPagedRequest `
                -Uri "https://graph.microsoft.com/beta/reports/authenticationMethods/userRegistrationDetails" `
                -MaxRetries $Config.MaxGraphRetries `
                -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                -PilotCollectionLimit $Config.PilotCollectionLimit

            $MethodPolicy = $null
            try {
                $MethodPolicy = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/beta/policies/authenticationMethodsPolicy"
            }
            catch {
                $Result.Warnings += "Authentication methods policy could not be collected: $($_.Exception.Message)"
            }

            $Result.Data = [ordered]@{
                UserRegistrationDetails = $Registration.Data
                AuthenticationMethodsPolicy = $MethodPolicy
            }
            $Result.CollectorState = if ($Registration.Partial) { "Partial" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Authentication methods collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "authentication-methods.json")
    return $Result
}
