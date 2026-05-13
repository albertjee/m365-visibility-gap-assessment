function Collect-PrivilegedAccess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$RunContext,[Parameter(Mandatory)][object]$Config,[switch]$SkipGraphConnect)

    $Result = New-CollectorResult -CollectorName "PrivilegedAccess" -RequiredPermissions @("RoleManagement.Read.Directory","Directory.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        }
        else {
            $RoleDefinitions = Invoke-M365GraphPagedRequest -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions" -MaxRetries $Config.MaxGraphRetries -RetryBaseSeconds $Config.GraphRetryBaseSeconds -PilotCollectionLimit $Config.PilotCollectionLimit
            $RoleAssignments = Invoke-M365GraphPagedRequest -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments" -MaxRetries $Config.MaxGraphRetries -RetryBaseSeconds $Config.GraphRetryBaseSeconds -PilotCollectionLimit $Config.PilotCollectionLimit

            $Eligibility = $null
            try {
                $Eligibility = Invoke-M365GraphPagedRequest -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilitySchedules" -MaxRetries $Config.MaxGraphRetries -RetryBaseSeconds $Config.GraphRetryBaseSeconds -PilotCollectionLimit $Config.PilotCollectionLimit
            }
            catch {
                $Result.Warnings += "PIM eligibility schedules could not be collected: $($_.Exception.Message)"
            }

            $Result.Data = [ordered]@{
                RoleDefinitions = $RoleDefinitions.Data
                RoleAssignments = $RoleAssignments.Data
                RoleEligibilitySchedules = if ($Eligibility) { $Eligibility.Data } else { @() }
            }
            $Result.CollectorState = "Completed"
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Privileged access collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "privileged-access.json")
    return $Result
}
