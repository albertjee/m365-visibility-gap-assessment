function Normalize-IntuneCompliance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawIntuneComplianceData
    )

    if ($null -eq $RawIntuneComplianceData) {
        $RawIntuneComplianceData = [pscustomobject]@{
            CompliancePolicies = @()
            CompliancePolicyAssignments = @()
            ManagedDevices = @()
        }
    }

    $Policies = @($RawIntuneComplianceData.CompliancePolicies)
    $Assignments = @($RawIntuneComplianceData.CompliancePolicyAssignments)
    $Devices = @($RawIntuneComplianceData.ManagedDevices)

    $PolicyRows = foreach ($Policy in $Policies) {
        $PolicyAssignments = @($Assignments | Where-Object PolicyId -eq $Policy.id)
        [pscustomobject]@{
            PolicyId = $Policy.id
            DisplayName = $Policy.displayName
            ODataType = $Policy.'@odata.type'
            CreatedDateTime = $Policy.createdDateTime
            LastModifiedDateTime = $Policy.lastModifiedDateTime
            AssignmentCount = $PolicyAssignments.Count
            IsAssigned = ($PolicyAssignments.Count -gt 0)
            EvidenceFile = "output/raw/intune-compliance.json"
        }
    }

    $DeviceRows = foreach ($Device in $Devices) {
        [pscustomobject]@{
            DeviceId = $Device.id
            DeviceName = $Device.deviceName
            UserPrincipalName = $Device.userPrincipalName
            OperatingSystem = $Device.operatingSystem
            ComplianceState = $Device.complianceState
            ManagementAgent = $Device.managementAgent
            LastSyncDateTime = $Device.lastSyncDateTime
            EnrolledDateTime = $Device.enrolledDateTime
            AzureADDeviceId = $Device.azureADDeviceId
            EvidenceFile = "output/raw/intune-compliance.json"
        }
    }

    $Output = [pscustomobject]@{
        PolicyRows = @($PolicyRows)
        DeviceRows = @($DeviceRows)
        PolicyCount = @($PolicyRows).Count
        AssignedPolicyCount = @($PolicyRows | Where-Object IsAssigned -eq $true).Count
        ManagedDeviceCount = @($DeviceRows).Count
        NonCompliantDeviceCount = @($DeviceRows | Where-Object ComplianceState -eq "noncompliant").Count
        UnknownComplianceDeviceCount = @($DeviceRows | Where-Object { $_.ComplianceState -match "unknown|configManager|inGracePeriod" }).Count
        WindowsDeviceCount = @($DeviceRows | Where-Object OperatingSystem -match "Windows").Count
        IosDeviceCount = @($DeviceRows | Where-Object OperatingSystem -match "iOS|iPad").Count
        AndroidDeviceCount = @($DeviceRows | Where-Object OperatingSystem -match "Android").Count
        MacDeviceCount = @($DeviceRows | Where-Object OperatingSystem -match "Mac").Count
    }

    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.NormalizedPath "intune-compliance.normalized.json")
    return $Output
}
