function Normalize-PrivilegedAccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [object]$RawPrivilegedData,

        [object]$Config
    )

    if ($null -eq $RawPrivilegedData) {
        $RawPrivilegedData = [pscustomobject]@{
            RoleDefinitions = @()
            RoleAssignments = @()
            RoleEligibilitySchedules = @()
        }
    }

    $RoleDefinitionsById = @{}
    foreach ($RoleDef in @($RawPrivilegedData.RoleDefinitions)) {
        $RoleDefinitionsById[$RoleDef.id] = $RoleDef
    }

    $Rows = @()
    foreach ($Assignment in @($RawPrivilegedData.RoleAssignments)) {
        $RoleDef = $RoleDefinitionsById[$Assignment.roleDefinitionId]
        $RoleName = if ($RoleDef) { $RoleDef.displayName } else { $Assignment.roleDefinitionId }

        $Rows += [pscustomobject]@{
            AssignmentId = $Assignment.id
            RoleDefinitionId = $Assignment.roleDefinitionId
            RoleName = $RoleName
            PrincipalId = $Assignment.principalId
            DirectoryScopeId = $Assignment.directoryScopeId
            AssignmentType = "Active"
            IsCriticalRole = (@($Config.PrivilegedRoleNames) -contains $RoleName)
            IsGlobalAdmin = ($RoleName -eq "Global Administrator")
            PrincipalType = ""
            UserId = $Assignment.principalId
            EvidenceFile = "output/raw/privileged-access.json"
        }
    }

    $EligibilityRows = @()
    foreach ($Eligible in @($RawPrivilegedData.RoleEligibilitySchedules)) {
        $RoleDef = $RoleDefinitionsById[$Eligible.roleDefinitionId]
        $RoleName = if ($RoleDef) { $RoleDef.displayName } else { $Eligible.roleDefinitionId }

        $EligibilityRows += [pscustomobject]@{
            EligibilityId = $Eligible.id
            RoleDefinitionId = $Eligible.roleDefinitionId
            RoleName = $RoleName
            PrincipalId = $Eligible.principalId
            DirectoryScopeId = $Eligible.directoryScopeId
            AssignmentType = "Eligible"
            IsCriticalRole = (@($Config.PrivilegedRoleNames) -contains $RoleName)
            IsGlobalAdmin = ($RoleName -eq "Global Administrator")
            UserId = $Eligible.principalId
            EvidenceFile = "output/raw/privileged-access.json"
        }
    }

    $Output = [pscustomobject]@{
        ActiveAssignments = @($Rows)
        EligibleAssignments = @($EligibilityRows)
        PIMEligibilityVisible = ($EligibilityRows.Count -gt 0)
    }

    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.NormalizedPath "privileged-access.normalized.json")
    return $Output
}
