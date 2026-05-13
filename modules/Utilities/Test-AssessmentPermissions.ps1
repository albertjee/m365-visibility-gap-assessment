function Test-AssessmentPermissions {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [string[]]$RequiredScopes = @()
    )

    $Context = Get-MgContext
    $GrantedScopes = @($Context.Scopes)

    $Missing = foreach ($Scope in $RequiredScopes) {
        if ($GrantedScopes -notcontains $Scope) {
            $Scope
        }
    }

    $Result = [pscustomobject]@{
        RequiredScopes = $RequiredScopes
        GrantedScopes  = $GrantedScopes
        MissingScopes  = @($Missing)
        HasAllRequired = (@($Missing).Count -eq 0)
    }

    if (-not $Result.HasAllRequired) {
        Write-AssessmentLog -RunContext $RunContext -Level "WARN" -Message "Missing Graph scopes: $($Result.MissingScopes -join ', ')"
    }

    return $Result
}
