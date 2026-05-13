function Normalize-IntuneAppProtection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawAppProtectionData
    )

    if ($null -eq $RawAppProtectionData) {
        $RawAppProtectionData = [pscustomobject]@{
            ManagedAppPolicies = @()
            ManagedAppPolicyAssignments = @()
            TargetedManagedAppConfigurations = @()
        }
    }

    $Policies = @($RawAppProtectionData.ManagedAppPolicies)
    $Assignments = @($RawAppProtectionData.ManagedAppPolicyAssignments)
    $TargetedConfigs = @($RawAppProtectionData.TargetedManagedAppConfigurations)

    $PolicyRows = foreach ($Policy in $Policies) {
        $PolicyAssignments = @($Assignments | Where-Object PolicyId -eq $Policy.id)
        $ODataType = [string]$Policy.'@odata.type'

        [pscustomobject]@{
            PolicyId = $Policy.id
            DisplayName = $Policy.displayName
            ODataType = $ODataType
            CreatedDateTime = $Policy.createdDateTime
            LastModifiedDateTime = $Policy.lastModifiedDateTime
            AssignmentCount = $PolicyAssignments.Count
            IsAssigned = ($PolicyAssignments.Count -gt 0)
            IsIosPolicy = ($ODataType -match "ios|iOs|managedAppProtection")
            IsAndroidPolicy = ($ODataType -match "android")
            PinRequired = [bool]$Policy.pinRequired
            PeriodOfflineBeforeAccessCheck = $Policy.periodOfflineBeforeAccessCheck
            PeriodOnlineBeforeAccessCheck = $Policy.periodOnlineBeforeAccessCheck
            AllowedDataStorageLocations = (@($Policy.allowedDataStorageLocations) -join ";")
            ManagedBrowser = $Policy.managedBrowser
            SaveAsBlocked = [bool]$Policy.saveAsBlocked
            EvidenceFile = "output/raw/intune-app-protection.json"
        }
    }

    $Output = [pscustomobject]@{
        PolicyRows = @($PolicyRows)
        TargetedManagedAppConfigurationCount = $TargetedConfigs.Count
        PolicyCount = @($PolicyRows).Count
        AssignedPolicyCount = @($PolicyRows | Where-Object IsAssigned -eq $true).Count
        IosPolicyCount = @($PolicyRows | Where-Object IsIosPolicy -eq $true).Count
        AndroidPolicyCount = @($PolicyRows | Where-Object IsAndroidPolicy -eq $true).Count
        PinRequiredPolicyCount = @($PolicyRows | Where-Object PinRequired -eq $true).Count
        SaveAsBlockedPolicyCount = @($PolicyRows | Where-Object SaveAsBlocked -eq $true).Count
    }

    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.NormalizedPath "intune-app-protection.normalized.json")
    return $Output
}
