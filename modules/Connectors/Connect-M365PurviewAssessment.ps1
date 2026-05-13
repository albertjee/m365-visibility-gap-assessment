function Connect-M365PurviewAssessment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipPurviewConnect
    )

    if ($SkipPurviewConnect) {
        Write-AssessmentLog -RunContext $RunContext -Level "WARN" -Message "Skipping Purview connection."
        return
    }

    $Module = Get-Module -ListAvailable -Name ExchangeOnlineManagement
    if (-not $Module) {
        Write-AssessmentLog -RunContext $RunContext -Level "WARN" -Message "ExchangeOnlineManagement module not found. Purview collectors may fail."
        return
    }

    try {
        Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Connecting to Microsoft Purview / IPPS session."
        Connect-IPPSSession | Out-Null
        Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Connected to Microsoft Purview / IPPS session."
    }
    catch {
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Purview connection failed: $($_.Exception.Message)"
        throw
    }
}
