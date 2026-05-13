function New-AssessmentRunContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$Config,

        [Parameter(Mandatory)]
        [string]$ScriptRoot
    )

    $RunId = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $OutputRoot = Join-Path $ScriptRoot $Config.OutputRoot

    $Context = [ordered]@{
        AssessmentRunId = $RunId
        ScriptRoot      = $ScriptRoot
        OutputRoot      = $OutputRoot
        RawPath         = Join-Path $OutputRoot "raw"
        NormalizedPath  = Join-Path $OutputRoot "normalized"
        FindingsPath    = Join-Path $OutputRoot "findings"
        EvidencePath    = Join-Path $OutputRoot "evidence"
        ReportsPath     = Join-Path $OutputRoot "reports"
        LogPath         = Join-Path $OutputRoot "assessment.log"
        StartedUtc      = (Get-Date).ToUniversalTime().ToString("o")
    }

    foreach ($Path in @($Context.OutputRoot, $Context.RawPath, $Context.NormalizedPath, $Context.FindingsPath, $Context.EvidencePath, $Context.ReportsPath)) {
        if (-not (Test-Path $Path)) {
            New-Item -Path $Path -ItemType Directory -Force | Out-Null
        }
    }

    $RunMetadataPath = Join-Path $Context.OutputRoot "assessment-run.json"
    $Context | ConvertTo-Json -Depth 10 | Out-File -FilePath $RunMetadataPath -Encoding utf8

    return [pscustomobject]$Context
}
