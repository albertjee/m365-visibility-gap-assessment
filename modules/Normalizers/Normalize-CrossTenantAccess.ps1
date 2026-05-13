function Normalize-CrossTenantAccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawCrossTenantData
    )

    if ($null -eq $RawCrossTenantData) {
        $RawCrossTenantData = [pscustomobject]@{
            Policy = $null
            DefaultPolicy = $null
            PartnerPolicies = @()
        }
    }

    $Default = $RawCrossTenantData.DefaultPolicy
    $Partners = @($RawCrossTenantData.PartnerPolicies)

    $InboundUsersAccessType = ""
    $OutboundUsersAccessType = ""
    $InboundAppsAccessType = ""
    $OutboundAppsAccessType = ""
    $TrustsExternalMfa = $false
    $TrustsExternalCompliantDevice = $false
    $TrustsExternalHybridAzureAdJoinedDevice = $false

    try { if ($Default) { $InboundUsersAccessType = $Default.b2bCollaborationInbound.usersAndGroups.accessType } } catch {}
    try { if ($Default) { $OutboundUsersAccessType = $Default.b2bCollaborationOutbound.usersAndGroups.accessType } } catch {}
    try { if ($Default) { $InboundAppsAccessType = $Default.b2bCollaborationInbound.applications.accessType } } catch {}
    try { if ($Default) { $OutboundAppsAccessType = $Default.b2bCollaborationOutbound.applications.accessType } } catch {}
    try { if ($Default) { $TrustsExternalMfa = [bool]$Default.inboundTrust.isMfaAccepted } } catch {}
    try { if ($Default) { $TrustsExternalCompliantDevice = [bool]$Default.inboundTrust.isCompliantDeviceAccepted } } catch {}
    try { if ($Default) { $TrustsExternalHybridAzureAdJoinedDevice = [bool]$Default.inboundTrust.isHybridAzureADJoinedDeviceAccepted } } catch {}

    $Output = [pscustomobject]@{
        PartnerPolicyCount = $Partners.Count
        InboundUsersAccessType = $InboundUsersAccessType
        OutboundUsersAccessType = $OutboundUsersAccessType
        InboundAppsAccessType = $InboundAppsAccessType
        OutboundAppsAccessType = $OutboundAppsAccessType
        TrustsExternalMfa = $TrustsExternalMfa
        TrustsExternalCompliantDevice = $TrustsExternalCompliantDevice
        TrustsExternalHybridAzureAdJoinedDevice = $TrustsExternalHybridAzureAdJoinedDevice
        EvidenceFile = "output/raw/cross-tenant-access.json"
    }

    Export-JsonSafe -InputObject $Output -Path (Join-Path $RunContext.NormalizedPath "cross-tenant-access.normalized.json")
    return $Output
}
