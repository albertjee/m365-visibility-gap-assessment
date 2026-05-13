function Get-M365DmarcTagValue {
    param([string]$Record,[string]$Tag)
    if ([string]::IsNullOrWhiteSpace($Record)) { return "" }
    $Pattern = "(^|;)\s*$Tag\s*=\s*([^;]+)"
    $Match = [regex]::Match($Record, $Pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($Match.Success) { return $Match.Groups[2].Value.Trim() }
    return ""
}

function Normalize-EmailAuthentication {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext,
        [object]$RawEmailAuthData
    )

    if ($null -eq $RawEmailAuthData) {
        $RawEmailAuthData = [pscustomobject]@{
            AcceptedDomains = @()
            DkimConfigs = @()
            DnsRecords = @()
        }
    }

    $DkimByDomain = @{}
    foreach ($Dkim in @($RawEmailAuthData.DkimConfigs)) {
        $DkimByDomain[[string]$Dkim.Domain] = $Dkim
    }

    $Rows = @()
    foreach ($Dns in @($RawEmailAuthData.DnsRecords)) {
        $DomainName = [string]$Dns.DomainName
        $SpfRecords = @($Dns.SpfTxt | Where-Object { $_ -match "^v=spf1" })
        $DmarcRecords = @($Dns.DmarcTxt | Where-Object { $_ -match "^v=DMARC1" })
        $Dmarc = if ($DmarcRecords.Count -gt 0) { [string]$DmarcRecords[0] } else { "" }
        $Dkim = $DkimByDomain[$DomainName]

        $Rows += [pscustomobject]@{
            DomainName = $DomainName
            SpfPresent = ($SpfRecords.Count -gt 0)
            SpfRecord = ($SpfRecords -join " | ")
            SpfHardFail = (($SpfRecords -join " ") -match "\-all")
            SpfSoftFail = (($SpfRecords -join " ") -match "~all")
            DkimConfigPresent = [bool]$Dkim
            DkimEnabled = if ($Dkim) { [bool]$Dkim.Enabled } else { $false }
            Selector1Present = (@($Dns.Selector1).Count -gt 0)
            Selector2Present = (@($Dns.Selector2).Count -gt 0)
            DmarcPresent = ($DmarcRecords.Count -gt 0)
            DmarcRecord = $Dmarc
            DmarcPolicy = (Get-M365DmarcTagValue -Record $Dmarc -Tag "p")
            DmarcSubdomainPolicy = (Get-M365DmarcTagValue -Record $Dmarc -Tag "sp")
            DmarcPct = (Get-M365DmarcTagValue -Record $Dmarc -Tag "pct")
            DmarcRua = (Get-M365DmarcTagValue -Record $Dmarc -Tag "rua")
            LookupErrors = (@($Dns.Errors) -join " | ")
            EvidenceFile = "output/raw/email-authentication.json"
        }
    }

    Export-JsonSafe -InputObject $Rows -Path (Join-Path $RunContext.NormalizedPath "email-authentication.normalized.json")
    return $Rows
}
