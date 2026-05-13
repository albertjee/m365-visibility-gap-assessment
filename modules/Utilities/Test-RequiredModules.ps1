function Test-RequiredModules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext
    )

    $RequiredModules = @(
        "Microsoft.Graph"
    )

    foreach ($ModuleName in $RequiredModules) {
        $Module = Get-Module -ListAvailable -Name $ModuleName
        if (-not $Module) {
            Write-AssessmentLog -RunContext $RunContext -Level "WARN" -Message "Required module not found: $ModuleName"
        } else {
            Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Found module: $ModuleName"
        }
    }
}
