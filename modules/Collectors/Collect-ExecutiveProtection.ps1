function Collect-ExecutiveProtection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipGraphConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "ExecutiveProtection" `
        -RequiredPermissions @("User.Read.All","Group.Read.All","Directory.Read.All")

    try {
        if ($SkipGraphConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because -SkipGraphConnect was supplied."
        }
        else {
            $ExecutiveGroup = $null
            $ExecutiveGroupMembers = @()
            $TitleCandidates = @()

            if (-not [string]::IsNullOrWhiteSpace($Config.ExecutiveGroupName)) {
                $GroupName = ([string]$Config.ExecutiveGroupName).Replace("'","''")
                try {
                    $GroupResult = Invoke-M365GraphPagedRequest `
                        -Uri "https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq '$GroupName'&`$select=id,displayName,mail,securityEnabled,mailEnabled" `
                        -MaxRetries $Config.MaxGraphRetries `
                        -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                        -PilotCollectionLimit 1

                    $ExecutiveGroup = @($GroupResult.Data | Select-Object -First 1)

                    if ($ExecutiveGroup) {
                        $MemberResult = Invoke-M365GraphPagedRequest `
                            -Uri "https://graph.microsoft.com/v1.0/groups/$($ExecutiveGroup.id)/members/microsoft.graph.user?`$select=id,displayName,userPrincipalName,jobTitle,department,accountEnabled,userType" `
                            -MaxRetries $Config.MaxGraphRetries `
                            -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                            -PilotCollectionLimit $Config.PilotCollectionLimit
                        $ExecutiveGroupMembers = $MemberResult.Data
                    }
                }
                catch {
                    $Result.Warnings += "Executive group lookup failed: $($_.Exception.Message)"
                }
            }

            $TitlePatterns = @($Config.ExecutiveTitlePatterns)
            if ($TitlePatterns.Count -gt 0) {
                try {
                    $Users = Invoke-M365GraphPagedRequest `
                        -Uri "https://graph.microsoft.com/v1.0/users?`$select=id,displayName,userPrincipalName,jobTitle,department,accountEnabled,userType" `
                        -MaxRetries $Config.MaxGraphRetries `
                        -RetryBaseSeconds $Config.GraphRetryBaseSeconds `
                        -PilotCollectionLimit $Config.PilotCollectionLimit

                    foreach ($User in @($Users.Data)) {
                        $Title = [string]$User.jobTitle
                        foreach ($Pattern in $TitlePatterns) {
                            if ($Title -match [regex]::Escape($Pattern)) {
                                $TitleCandidates += $User
                                break
                            }
                        }
                    }
                }
                catch {
                    $Result.Warnings += "Executive title candidate discovery failed: $($_.Exception.Message)"
                }
            }

            $Result.Data = [ordered]@{
                ExecutiveGroupName = $Config.ExecutiveGroupName
                ExecutiveGroup = $ExecutiveGroup
                ExecutiveGroupMembers = $ExecutiveGroupMembers
                TitleCandidates = $TitleCandidates
            }

            $Result.CollectorState = if ($Result.Warnings.Count -gt 0) { "CompletedWithWarnings" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Executive protection collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "executive-protection.json")
    return $Result
}
