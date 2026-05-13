function Collect-TenantMetadata {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [Parameter(Mandatory)]
        [object]$Config,

        [switch]$SkipGraphConnect
    )

    $Result = New-CollectorResult -CollectorName "TenantMetadata" -RequiredPermissions @("Directory.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        } else {
            $Org = Get-MgOrganization
            $Domains = Get-MgDomain -All
            $Skus = Get-MgSubscribedSku -All

            $Result.Data = [ordered]@{
                Organization = $Org
                Domains      = $Domains
                SubscribedSkus = $Skus
                TenantPrimaryDomain = ($Domains | Where-Object IsDefault -eq $true | Select-Object -First 1).Id
            }
            $Result.CollectorState = "Completed"
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Tenant metadata collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "tenant-metadata.json")
    return $Result
}
