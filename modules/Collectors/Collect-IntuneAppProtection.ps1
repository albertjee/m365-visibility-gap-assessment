function Collect-IntuneAppProtection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipGraphConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "IntuneAppProtection" `
        -RequiredPermissions @("DeviceManagementApps.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        }
        else {
            $ManagedAppPolicies = Invoke-M365GraphPagedRequest `
                -Uri "https://graph.microsoft.com/v1.0/deviceAppManagement/managedAppPolicies" `
                -MaxRetries $Config.MaxGraphRetries `
                -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                -PilotCollectionLimit $Config.PilotCollectionLimit

            $TargetedConfigs = Invoke-M365GraphPagedRequest `
                -Uri "https://graph.microsoft.com/v1.0/deviceAppManagement/targetedManagedAppConfigurations" `
                -MaxRetries $Config.MaxGraphRetries `
                -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                -PilotCollectionLimit $Config.PilotCollectionLimit

            $Assignments = @()
            foreach ($Policy in @($ManagedAppPolicies.Data)) {
                try {
                    $AssignResult = Invoke-M365GraphPagedRequest `
                        -Uri "https://graph.microsoft.com/v1.0/deviceAppManagement/managedAppPolicies/$($Policy.id)/assignments" `
                        -MaxRetries $Config.MaxGraphRetries `
                        -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                        -PilotCollectionLimit $Config.PilotCollectionLimit
                    foreach ($A in @($AssignResult.Data)) {
                        $Assignments += [pscustomobject]@{
                            PolicyId = $Policy.id
                            PolicyDisplayName = $Policy.displayName
                            Assignment = $A
                        }
                    }
                }
                catch {
                    $Result.Warnings += "Managed app policy assignment collection failed for $($Policy.displayName): $($_.Exception.Message)"
                }
            }

            $Result.Data = [ordered]@{
                ManagedAppPolicies = $ManagedAppPolicies.Data
                ManagedAppPolicyAssignments = $Assignments
                TargetedManagedAppConfigurations = $TargetedConfigs.Data
            }

            $Result.CollectorState = if ($ManagedAppPolicies.Partial -or $TargetedConfigs.Partial -or $Result.Warnings.Count -gt 0) { "CompletedWithWarnings" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Intune App Protection collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "intune-app-protection.json")
    return $Result
}
