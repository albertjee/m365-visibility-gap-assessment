function New-EvidenceManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext
    )

    $ManifestPath = Join-Path $RunContext.EvidencePath "evidence-manifest.csv"

    $Files = Get-ChildItem -Path $RunContext.OutputRoot -Recurse -File |
        Where-Object { $_.FullName -notlike "*evidence-manifest.csv" }

    $Rows = foreach ($File in $Files) {
        $Hash = Get-FileHash -Path $File.FullName -Algorithm SHA256
        [pscustomobject]@{
            AssessmentRunId = $RunContext.AssessmentRunId
            FileName = $File.Name
            RelativePath = $File.FullName.Replace($RunContext.OutputRoot, "").TrimStart("\","/")
            SHA256 = $Hash.Hash
            CreatedUtc = $File.CreationTimeUtc.ToString("o")
            CollectorName = ""
            CollectorState = ""
        }
    }

    $Rows | Export-Csv -Path $ManifestPath -NoTypeInformation -Encoding utf8

    Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Evidence manifest generated: $ManifestPath"
}
