function Normalize-BreakGlassReadiness {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [object]$RawBreakGlassData,

        [object]$NormalizedPrivilegedAccess
    )

    if ($null -eq $RawBreakGlassData) {
        $RawBreakGlassData = [pscustomobject]@{
            ConfiguredUserPrincipalNames = @()
            Accounts = @()
            RecentSignIns = @()
        }
    }

    if ($null -eq $NormalizedPrivilegedAccess) {
        $NormalizedPrivilegedAccess = [pscustomobject]@{
            ActiveAssignments = @()
            EligibleAssignments = @()
        }
    }

    $PrivilegedPrincipalIds = @($NormalizedPrivilegedAccess.ActiveAssignments | ForEach-Object { $_.PrincipalId })
    $Rows = @()

    foreach ($ConfiguredUpn in @($RawBreakGlassData.ConfiguredUserPrincipalNames)) {
        $Account = @($RawBreakGlassData.Accounts | Where-Object userPrincipalName -eq $ConfiguredUpn | Select-Object -First 1)
        $RecentSignIns = @($RawBreakGlassData.RecentSignIns | Where-Object userPrincipalName -eq $ConfiguredUpn)

        $Rows += [pscustomobject]@{
            ConfiguredUserPrincipalName = $ConfiguredUpn
            Found = [bool]$Account
            UserId = if ($Account) { $Account.id } else { "" }
            DisplayName = if ($Account) { $Account.displayName } else { "" }
            AccountEnabled = if ($Account) { [bool]$Account.accountEnabled } else { $false }
            UserType = if ($Account) { $Account.userType } else { "" }
            OnPremisesSyncEnabled = if ($Account) { [bool]$Account.onPremisesSyncEnabled } else { $false }
            IsCloudOnly = if ($Account) { -not [bool]$Account.onPremisesSyncEnabled } else { $false }
            HasPrivilegedRoleAssignment = if ($Account) { $PrivilegedPrincipalIds -contains $Account.id } else { $false }
            RecentSignInCount = $RecentSignIns.Count
            EvidenceFile = "output/raw/breakglass-readiness.json"
        }
    }

    Export-JsonSafe -InputObject $Rows -Path (Join-Path $RunContext.NormalizedPath "breakglass-readiness.normalized.json")
    return $Rows
}
