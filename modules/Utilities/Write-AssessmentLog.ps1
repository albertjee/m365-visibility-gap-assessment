function Write-AssessmentLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [ValidateSet("DEBUG","INFO","WARN","ERROR")]
        [string]$Level = "INFO",

        [Parameter(Mandatory)]
        [string]$Message
    )

    $Line = "{0} [{1}] {2}" -f (Get-Date).ToUniversalTime().ToString("o"), $Level, $Message
    Add-Content -Path $RunContext.LogPath -Value $Line -Encoding utf8

    if ($Level -in @("WARN","ERROR")) {
        Write-Warning $Message
    } else {
        Write-Host $Line
    }
}
