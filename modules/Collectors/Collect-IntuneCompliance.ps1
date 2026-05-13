function Collect-IntuneCompliance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipGraphConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "IntuneCompliance" `
        -RequiredPermissions @("DeviceManagementConfiguration.Read.All","DeviceManagementManagedDevices.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        }
        else {
            $Policies = Invoke-M365GraphPagedRequest `
                -Uri "https://graph.microsoft.com/v1.0/deviceManagement/deviceCompliancePolicies" `
                -MaxRetries $Config.MaxGraphRetries `
                -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                -PilotCollectionLimit $Config.PilotCollectionLimit

            $DevicesLimit = 0
            try { $DevicesLimit = [int]$Config.ManagedDeviceCollectionLimit } catch {}
            if ($DevicesLimit -le 0) { $DevicesLimit = [int]$Config.PilotCollectionLimit }

            $Devices = Invoke-M365GraphPagedRequest `
                -Uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?`$select=id,deviceName,userPrincipalName,operatingSystem,complianceState,managementAgent,lastSyncDateTime,enrolledDateTime,azureADDeviceId" `
                -MaxRetries $Config.MaxGraphRetries `
                -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                -PilotCollectionLimit $DevicesLimit

            $Assignments = @()
            foreach ($Policy in @($Policies.Data)) {
                try {
                    $AssignResult = Invoke-M365GraphPagedRequest `
                        -Uri "https://graph.microsoft.com/v1.0/deviceManagement/deviceCompliancePolicies/$($Policy.id)/assignments" `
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
                    $Result.Warnings += "Compliance policy assignment collection failed for $($Policy.displayName): $($_.Exception.Message)"
                }
            }

            $Result.Data = [ordered]@{
                CompliancePolicies = $Policies.Data
                CompliancePolicyAssignments = $Assignments
                ManagedDevices = $Devices.Data
            }

            $Result.CollectorState = if ($Policies.Partial -or $Devices.Partial -or $Result.Warnings.Count -gt 0) { "CompletedWithWarnings" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Intune compliance collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "intune-compliance.json")
    return $Result
}
