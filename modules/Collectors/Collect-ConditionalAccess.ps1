function Collect-ConditionalAccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [Parameter(Mandatory)]
        [object]$Config,

        [switch]$SkipGraphConnect
    )

    $Result = New-CollectorResult -CollectorName "ConditionalAccess" -RequiredPermissions @("Policy.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        } else {
            # Use direct Graph endpoint so pagination/retry framework can be exercised.
            $Paged = Invoke-M365GraphPagedRequest `
                -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" `
                -MaxRetries $Config.MaxGraphRetries `
                -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                -PilotCollectionLimit $Config.PilotCollectionLimit

            $Result.Data = $Paged.Data
            $Result.CollectorState = if ($Paged.Partial) { "Partial" } else { "Completed" }
            if ($Paged.Partial) {
                $Result.Warnings += $Paged.Message
            }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Conditional Access collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "conditional-access.json")
    return $Result
}
