function Collect-EmailAuthentication {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][object]$Config,
        [switch]$SkipExchangeConnect
    )

    $Result = New-CollectorResult `
        -CollectorName "EmailAuthentication" `
        -RequiredPermissions @("Exchange Online read permissions","DNS lookup capability")

    try {
        if ($SkipExchangeConnect) {
            $Result.CollectorState = "Skipped"
            $Result.Error = "Skipped because Exchange connection was skipped."
        }
        else {
            $AcceptedDomains = @()
            $DkimConfigs = @()
            $DnsRecords = @()

            try { $AcceptedDomains = @(Get-AcceptedDomain) } catch { $Result.Warnings += "Get-AcceptedDomain failed: $($_.Exception.Message)" }
            try { $DkimConfigs = @(Get-DkimSigningConfig) } catch { $Result.Warnings += "Get-DkimSigningConfig failed: $($_.Exception.Message)" }

            foreach ($Domain in $AcceptedDomains) {
                $DomainName = [string]$Domain.DomainName
                if ([string]::IsNullOrWhiteSpace($DomainName)) { continue }

                $Record = [ordered]@{
                    DomainName = $DomainName
                    SpfTxt = @()
                    DmarcTxt = @()
                    Selector1 = @()
                    Selector2 = @()
                    Errors = @()
                }

                try { $Record.SpfTxt = @(Resolve-DnsName -Name $DomainName -Type TXT -ErrorAction Stop | ForEach-Object { $_.Strings -join "" }) }
                catch { $Record.Errors += "SPF TXT lookup failed: $($_.Exception.Message)" }

                try { $Record.DmarcTxt = @(Resolve-DnsName -Name "_dmarc.$DomainName" -Type TXT -ErrorAction Stop | ForEach-Object { $_.Strings -join "" }) }
                catch { $Record.Errors += "DMARC TXT lookup failed: $($_.Exception.Message)" }

                try { $Record.Selector1 = @(Resolve-DnsName -Name "selector1._domainkey.$DomainName" -Type CNAME -ErrorAction Stop | ForEach-Object { $_.NameHost }) }
                catch { $Record.Errors += "Selector1 lookup failed: $($_.Exception.Message)" }

                try { $Record.Selector2 = @(Resolve-DnsName -Name "selector2._domainkey.$DomainName" -Type CNAME -ErrorAction Stop | ForEach-Object { $_.NameHost }) }
                catch { $Record.Errors += "Selector2 lookup failed: $($_.Exception.Message)" }

                $DnsRecords += [pscustomobject]$Record
            }

            $Result.Data = [ordered]@{
                AcceptedDomains = $AcceptedDomains
                DkimConfigs = $DkimConfigs
                DnsRecords = $DnsRecords
            }
            $Result.CollectorState = if ($Result.Warnings.Count -gt 0) { "CompletedWithWarnings" } else { "Completed" }
        }
    }
    catch {
        $Result.CollectorState = "Failed"
        $Result.Error = $_.Exception.Message
        Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Email authentication collection failed: $($_.Exception.Message)"
    }

    $Result.CompletedUtc = (Get-Date).ToUniversalTime().ToString("o")
    Export-JsonSafe -InputObject $Result -Path (Join-Path $RunContext.RawPath "email-authentication.json")
    return $Result
}
