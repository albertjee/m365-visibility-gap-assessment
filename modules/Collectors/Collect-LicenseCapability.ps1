function Collect-LicenseCapability {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [Parameter(Mandatory)]
        [object]$Config,

        [switch]$SkipGraphConnect
    )

    $Result = New-CollectorResult -CollectorName "LicenseCapability" -RequiredPermissions @("Directory.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        }
        else {
            $Skus = Get-MgSubscribedSku -All

            $CapabilityHints = foreach ($Sku in $Skus) {
                [pscustomobject]@{
                    SkuPartNumber = $Sku.SkuPartNumber
                    SkuId = $Sku.SkuId
                    ConsumedUnits = $Sku.ConsumedUnits
                    EnabledUnits = $Sku.PrepaidUnits.Enabled
                    SuspendedUnits = $Sku.PrepaidUnits.Suspended
                    WarningUnits = $Sku.PrepaidUnits.Warning
                    PossibleCapability = switch -Regex ($Sku.SkuPartNumber) {
                        "AAD_PREMIUM_P2|EMS|SPE_E5|M365_E5|ENTERPRISEPREMIUM" { "May include Entra ID P2 / advanced identity capabilities"; break }
                        "AAD_PREMIUM|SPE_E3|M365_E3|ENTERPRISEPACK" { "May include Entra ID P1 / Conditional Access capabilities"; break }
                        "ATP|DEFENDER|MDO|THREAT" { "May include Defender for Office 365 capabilities"; break }
                        "INTUNE|EMS" { "May include Intune capabilities"; break }
                        default { "General or unknown capability" }
                    }
                }
            }

            $Result.Data = $CapabilityHints
            $Result.CollectorState = "Completed"
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "License capability collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "license-capability.json")
    return $Result
}
