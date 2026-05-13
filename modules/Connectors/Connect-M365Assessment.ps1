function Connect-M365Assessment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [Parameter(Mandatory)]
        [object]$Config
    )

    $Scopes = @(
        "Directory.Read.All",
        "Policy.Read.All",
        "User.Read.All",
        "Group.Read.All",
        "RoleManagement.Read.Directory",
        "Reports.Read.All",
        "AuditLog.Read.All",
        "DeviceManagementConfiguration.Read.All",
        "DeviceManagementManagedDevices.Read.All",
        "DeviceManagementApps.Read.All",
        "Application.Read.All",
        "DelegatedPermissionGrant.Read.All"
    )

    Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Connecting to Microsoft Graph with read-oriented scopes."
    Connect-MgGraph -Scopes $Scopes -NoWelcome | Out-Null

    $Context = Get-MgContext
    Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Connected to Graph. TenantId: $($Context.TenantId)"
}
