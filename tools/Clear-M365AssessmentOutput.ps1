<#
.SYNOPSIS
    Clears generated assessment output.

.DESCRIPTION
    Deletes the output folder so a clean local test can be run.
#>

[CmdletBinding(SupportsShouldProcess)]
param()

$ScriptRoot = Split-Path -Parent $PSScriptRoot
$OutputPath = Join-Path $ScriptRoot "output"

if (Test-Path $OutputPath) {
    if ($PSCmdlet.ShouldProcess($OutputPath, "Remove assessment output")) {
        Remove-Item -Path $OutputPath -Recurse -Force
        Write-Host "Removed: $OutputPath"
    }
}
else {
    Write-Host "No output folder found."
}
