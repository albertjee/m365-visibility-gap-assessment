function New-FindingsCsv {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [object[]]$Findings
    )

    $CsvPath = Join-Path $RunContext.FindingsPath "findings.csv"
    $JsonPath = Join-Path $RunContext.FindingsPath "findings.json"

    $Findings | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding utf8
    Export-JsonSafe -InputObject $Findings -Path $JsonPath

    Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Findings exported: $CsvPath"
}
