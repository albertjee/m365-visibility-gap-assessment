function New-CollectorResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$CollectorName,

        [ValidateSet("Started","Completed","CompletedWithWarnings","Partial","Skipped","SkippedMissingPermission","SkippedMissingLicense","SkippedMissingModule","Failed","NotApplicable")]
        [string]$CollectorState = "Started",

        [object]$Data = $null,

        [string]$ErrorMessage = "",

        [string[]]$Warnings = @(),

        [string[]]$RequiredPermissions = @(),

        [string[]]$RequiredLicenses = @()
    )

    return [pscustomobject][ordered]@{
        CollectorName        = $CollectorName
        CollectorState       = $CollectorState
        StartedUtc           = (Get-Date).ToUniversalTime().ToString("o")
        CompletedUtc         = $null
        Data                 = $Data
        Error                = $ErrorMessage
        Warnings             = $Warnings
        RequiredPermissions  = $RequiredPermissions
        RequiredLicenses     = $RequiredLicenses
    }
}
