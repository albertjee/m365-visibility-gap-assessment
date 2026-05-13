function Export-JsonSafe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [string]$Path,

        [int]$Depth = 20
    )

    $Parent = Split-Path -Parent $Path
    if (-not (Test-Path $Parent)) {
        New-Item -Path $Parent -ItemType Directory -Force | Out-Null
    }

    $InputObject | ConvertTo-Json -Depth $Depth | Out-File -FilePath $Path -Encoding utf8
}
