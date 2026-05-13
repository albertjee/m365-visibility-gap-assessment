function Get-M365SafeJoin {
    param([object]$Value)
    if ($null -eq $Value) { return "" }
    return (@($Value) | ForEach-Object { [string]$_ }) -join ";"
}

function Normalize-ConditionalAccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [object[]]$RawPolicies
    )

    $Normalized = @()

    foreach ($Policy in @($RawPolicies)) {
        $Conditions = $Policy.conditions
        $Users = $Conditions.users
        $Apps = $Conditions.applications
        $Grant = $Policy.grantControls
        $Session = $Policy.sessionControls

        $GrantBuiltIns = Get-M365SafeJoin $Grant.builtInControls
        $ClientAppTypes = Get-M365SafeJoin $Conditions.clientAppTypes

        $Normalized += [pscustomobject]@{
            PolicyId = $Policy.id
            PolicyName = $Policy.displayName
            State = $Policy.state
            CreatedDateTime = $Policy.createdDateTime
            ModifiedDateTime = $Policy.modifiedDateTime

            IncludedUsers = Get-M365SafeJoin $Users.includeUsers
            ExcludedUsers = Get-M365SafeJoin $Users.excludeUsers
            IncludedGroups = Get-M365SafeJoin $Users.includeGroups
            ExcludedGroups = Get-M365SafeJoin $Users.excludeGroups
            IncludedRoles = Get-M365SafeJoin $Users.includeRoles
            ExcludedRoles = Get-M365SafeJoin $Users.excludeRoles

            IncludedApplications = Get-M365SafeJoin $Apps.includeApplications
            ExcludedApplications = Get-M365SafeJoin $Apps.excludeApplications
            ClientAppTypes = $ClientAppTypes

            GrantControls = $GrantBuiltIns
            UsesMfa = ($GrantBuiltIns -match "mfa")
            UsesCompliantDevice = ($GrantBuiltIns -match "compliantDevice")
            UsesApprovedClientApp = ($GrantBuiltIns -match "approvedApplication|compliantApplication")
            AuthenticationStrengthId = $Grant.authenticationStrength.id
            AuthenticationStrengthName = $Grant.authenticationStrength.displayName

            SessionControlsPresent = [bool]$Session
            HasSignInFrequency = [bool]$Session.signInFrequency
            HasPersistentBrowserControl = [bool]$Session.persistentBrowser
            HasAppEnforcedRestrictions = [bool]$Session.applicationEnforcedRestrictions
            HasCloudAppSecurity = [bool]$Session.cloudAppSecurity

            ExclusionCount = @($Users.excludeUsers).Count + @($Users.excludeGroups).Count + @($Users.excludeRoles).Count + @($Apps.excludeApplications).Count
            AppliesToAllUsers = (@($Users.includeUsers) -contains "All")
            AppliesToAllApps = (@($Apps.includeApplications) -contains "All")
            BlocksLegacyClientTypes = ($ClientAppTypes -match "exchangeActiveSync|other")

            EvidenceFile = "output/raw/conditional-access.json"
        }
    }

    Export-JsonSafe -InputObject $Normalized -Path (Join-Path $RunContext.NormalizedPath "conditional-access.normalized.json")
    return $Normalized
}
