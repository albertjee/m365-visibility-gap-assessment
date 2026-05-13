function Connect-M365ExchangeAssessment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [Parameter(Mandatory)]
        [object]$Config,

        [switch]$SkipExchangeConnect
    )

    if ($SkipExchangeConnect) {
        Write-AssessmentLog -RunContext $RunContext -Level "WARN" -Message "Skipping Exchange Online connection."
        return
    }

    $Module = Get-Module -ListAvailable -Name ExchangeOnlineManagement
    if (-not $Module) {
        Write-AssessmentLog -RunContext $RunContext -Level "WARN" -Message "ExchangeOnlineManagement module not found. Exchange collectors may fail."
        return
    }

    try {
        Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Connecting to Exchange Online."
        Connect-ExchangeOnline -ShowBanner:$false | Out-Null
        Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Connected to Exchange Online."
    }
    catch {
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Exchange Online connection failed: $($_.Exception.Message)"
        throw
    }
}
