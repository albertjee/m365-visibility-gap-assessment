function Invoke-M365GraphPagedRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Uri,

        [int]$MaxRetries = 5,

        [int]$RetryBaseSeconds = 5,

        [int]$PilotCollectionLimit = 0,

        [switch]$ReturnRawResponse
    )

    $Results = New-Object System.Collections.Generic.List[object]
    $NextLink = $Uri
    $RequestCount = 0

    while ($NextLink) {
        $RetryCount = 0
        $Succeeded = $false

        while (-not $Succeeded) {
            try {
                $RequestCount++
                $Response = Invoke-MgGraphRequest -Method GET -Uri $NextLink

                if ($ReturnRawResponse) {
                    $Results.Add($Response)
                }
                elseif ($Response.PSObject.Properties.Name -contains "value") {
                    foreach ($Item in @($Response.value)) {
                        $Results.Add($Item)
                        if ($PilotCollectionLimit -gt 0 -and $Results.Count -ge $PilotCollectionLimit) {
                            return [pscustomobject]@{
                                Data = $Results
                                Completed = $true
                                Partial = $true
                                RequestCount = $RequestCount
                                Message = "PilotCollectionLimit reached."
                            }
                        }
                    }
                }
                else {
                    $Results.Add($Response)
                }

                if ($Response.PSObject.Properties.Name -contains "@odata.nextLink") {
                    $NextLink = $Response.'@odata.nextLink'
                }
                else {
                    $NextLink = $null
                }

                $Succeeded = $true
            }
            catch {
                $StatusCode = $null
                $RetryAfter = $null

                try { $StatusCode = [int]$_.Exception.Response.StatusCode.value__ } catch {}
                try { $RetryAfter = $_.Exception.Response.Headers["Retry-After"] } catch {}

                if (($StatusCode -eq 429 -or $StatusCode -eq 503) -and $RetryCount -lt $MaxRetries) {
                    if ($RetryAfter) {
                        $SleepSeconds = [int]$RetryAfter
                    }
                    else {
                        $SleepSeconds = [int]($RetryBaseSeconds * [Math]::Pow(2, $RetryCount))
                    }

                    Start-Sleep -Seconds $SleepSeconds
                    $RetryCount++
                    continue
                }

                throw
            }
        }
    }

    return [pscustomobject]@{
        Data = $Results
        Completed = $true
        Partial = $false
        RequestCount = $RequestCount
        Message = "Completed."
    }
}
