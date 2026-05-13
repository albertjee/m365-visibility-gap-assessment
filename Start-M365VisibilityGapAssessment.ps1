<#
.SYNOPSIS
    Starts a read-only Microsoft 365 Visibility Gap Assessment.

.DESCRIPTION
    Rev 1.1 v1.0 RC1 runner. This script loads modules, initializes the
    assessment run context, connects to services when requested, executes
    enabled collectors, generates findings, creates a Markdown report, and
    writes an evidence manifest.

.NOTES
    Read-only by design. No remediation or tenant mutation actions.
#>

[CmdletBinding()]
param(
    [string]$ConfigPath = ".\assessment.config.json",
    [switch]$SkipGraphConnect,
    [switch]$SkipExchangeConnect,
    [switch]$SkipPurviewConnect
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

# Utilities
. "$ScriptRoot\modules\Utilities\Write-AssessmentLog.ps1"
. "$ScriptRoot\modules\Utilities\New-AssessmentRunContext.ps1"
. "$ScriptRoot\modules\Utilities\Test-RequiredModules.ps1"
. "$ScriptRoot\modules\Utilities\Export-JsonSafe.ps1"
. "$ScriptRoot\modules\Utilities\New-CollectorResult.ps1"
. "$ScriptRoot\modules\Utilities\Invoke-M365GraphPagedRequest.ps1"
. "$ScriptRoot\modules\Utilities\Test-AssessmentPermissions.ps1"

# Connectors
. "$ScriptRoot\modules\Connectors\Connect-M365Assessment.ps1"
. "$ScriptRoot\modules\Connectors\Connect-M365ExchangeAssessment.ps1"
. "$ScriptRoot\modules\Connectors\Connect-M365PurviewAssessment.ps1"

# Collectors
. "$ScriptRoot\modules\Collectors\Collect-TenantMetadata.ps1"
. "$ScriptRoot\modules\Collectors\Collect-LicenseCapability.ps1"
. "$ScriptRoot\modules\Collectors\Collect-ConditionalAccess.ps1"
. "$ScriptRoot\modules\Collectors\Collect-AuthenticationMethods.ps1"
. "$ScriptRoot\modules\Collectors\Collect-PrivilegedAccess.ps1"
. "$ScriptRoot\modules\Collectors\Collect-BreakGlassReadiness.ps1"
. "$ScriptRoot\modules\Collectors\Collect-DefenderPhishing.ps1"
. "$ScriptRoot\modules\Collectors\Collect-EmailAuthentication.ps1"
. "$ScriptRoot\modules\Collectors\Collect-OAuthConsent.ps1"
. "$ScriptRoot\modules\Collectors\Collect-CrossTenantAccess.ps1"
. "$ScriptRoot\modules\Collectors\Collect-MailboxPersistence.ps1"
. "$ScriptRoot\modules\Collectors\Collect-IntuneCompliance.ps1"
. "$ScriptRoot\modules\Collectors\Collect-IntuneAppProtection.ps1"
. "$ScriptRoot\modules\Collectors\Collect-PurviewProtection.ps1"
. "$ScriptRoot\modules\Collectors\Collect-AuditReadiness.ps1"
. "$ScriptRoot\modules\Collectors\Collect-ExecutiveProtection.ps1"

# Normalizers
. "$ScriptRoot\modules\Normalizers\Normalize-ConditionalAccess.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-AuthenticationMethods.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-PrivilegedAccess.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-BreakGlassReadiness.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-DefenderPhishing.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-EmailAuthentication.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-OAuthConsent.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-CrossTenantAccess.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-MailboxPersistence.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-IntuneCompliance.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-IntuneAppProtection.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-PurviewProtection.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-AuditReadiness.ps1"
. "$ScriptRoot\modules\Normalizers\Normalize-ExecutiveProtection.ps1"

# Findings
. "$ScriptRoot\modules\Findings\New-M365AssessmentFinding.ps1"
. "$ScriptRoot\modules\Findings\rules.conditionalaccess.ps1"
. "$ScriptRoot\modules\Findings\rules.authenticationmethods.ps1"
. "$ScriptRoot\modules\Findings\rules.privilegedaccess.ps1"
. "$ScriptRoot\modules\Findings\rules.breakglass.ps1"
. "$ScriptRoot\modules\Findings\rules.defenderphishing.ps1"
. "$ScriptRoot\modules\Findings\rules.emailauthentication.ps1"
. "$ScriptRoot\modules\Findings\rules.oauthconsent.ps1"
. "$ScriptRoot\modules\Findings\rules.crosstenantaccess.ps1"
. "$ScriptRoot\modules\Findings\rules.mailboxpersistence.ps1"
. "$ScriptRoot\modules\Findings\rules.intunecompliance.ps1"
. "$ScriptRoot\modules\Findings\rules.intuneappprotection.ps1"
. "$ScriptRoot\modules\Findings\rules.purviewprotection.ps1"
. "$ScriptRoot\modules\Findings\rules.auditreadiness.ps1"
. "$ScriptRoot\modules\Findings\rules.executiveprotection.ps1"

# Reporting
. "$ScriptRoot\modules\Reporting\New-FindingsCsv.ps1"
. "$ScriptRoot\modules\Reporting\New-MarkdownReport.ps1"
. "$ScriptRoot\modules\Reporting\New-EvidenceManifest.ps1"

if (-not (Test-Path $ConfigPath)) {
    throw "Config file not found: $ConfigPath. Copy assessment.config.example.json to assessment.config.json first."
}

$Config = Get-Content $ConfigPath -Raw | ConvertFrom-Json
$RunContext = New-AssessmentRunContext -Config $Config -ScriptRoot $ScriptRoot

Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Starting Microsoft 365 Visibility Gap Assessment Rev 1.1 v1.0 RC1"
Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "AssessmentRunId: $($RunContext.AssessmentRunId)"

Test-RequiredModules -RunContext $RunContext

if (-not $SkipGraphConnect) {
    Connect-M365Assessment -RunContext $RunContext -Config $Config
} else {
    Write-AssessmentLog -RunContext $RunContext -Level "WARN" -Message "Skipping Graph connection because -SkipGraphConnect was supplied."
}

$NeedsExchange = ($Config.Collectors.DefenderPhishing -or $Config.Collectors.EmailAuthentication -or $Config.Collectors.MailboxPersistence -or $Config.Collectors.AuditReadiness)
if ($NeedsExchange -and -not $SkipExchangeConnect -and -not $SkipGraphConnect) {
    Connect-M365ExchangeAssessment -RunContext $RunContext -Config $Config
}
elseif ($NeedsExchange) {
    Write-AssessmentLog -RunContext $RunContext -Level "WARN" -Message "Skipping Exchange Online connection."
}

$NeedsPurview = ($Config.Collectors.PurviewProtection)
if ($NeedsPurview -and -not $SkipPurviewConnect -and -not $SkipGraphConnect) {
    Connect-M365PurviewAssessment -RunContext $RunContext -Config $Config
}
elseif ($NeedsPurview) {
    Write-AssessmentLog -RunContext $RunContext -Level "WARN" -Message "Skipping Purview connection."
}

$AllFindings = @()

# Shared normalized state
$TenantResult = $null
$CaNormalized = @()
$AuthNormalized = @()
$PrivilegedNormalized = [pscustomobject]@{ ActiveAssignments = @(); EligibleAssignments = @(); PIMEligibilityVisible = $false }
$BgNormalized = @()
$PhishNormalized = $null
$EmailAuthNormalized = @()
$OAuthNormalized = $null
$XtapNormalized = $null
$MailboxNormalized = $null
$IntuneNormalized = $null
$MamNormalized = $null
$PurviewNormalized = $null
$AuditNormalized = $null
$ExecNormalized = $null

try {
    if ($Config.Collectors.TenantMetadata) {
        $TenantResult = Collect-TenantMetadata -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $null = Collect-LicenseCapability -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
    }

    if ($Config.Collectors.ConditionalAccess) {
        $CaRaw = Collect-ConditionalAccess -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $CaNormalized = Normalize-ConditionalAccess -RunContext $RunContext -RawPolicies $CaRaw.Data
        $AllFindings += Invoke-ConditionalAccessFindingRules -RunContext $RunContext -NormalizedPolicies $CaNormalized
    }

    if ($Config.Collectors.PrivilegedAccess) {
        $PrivRaw = Collect-PrivilegedAccess -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $PrivilegedNormalized = Normalize-PrivilegedAccess -RunContext $RunContext -RawPrivilegedData $PrivRaw.Data -Config $Config
        $AllFindings += Invoke-PrivilegedAccessFindingRules -RunContext $RunContext -NormalizedPrivilegedAccess $PrivilegedNormalized
    }

    if ($Config.Collectors.AuthenticationMethods) {
        $AuthRaw = Collect-AuthenticationMethods -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $AuthNormalized = Normalize-AuthenticationMethods -RunContext $RunContext -RawAuthenticationData $AuthRaw.Data
        $AllFindings += Invoke-AuthenticationMethodsFindingRules -RunContext $RunContext -NormalizedAuthenticationMethods $AuthNormalized
    }

    if ($Config.Collectors.BreakGlassReadiness) {
        $BgRaw = Collect-BreakGlassReadiness -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $BgNormalized = Normalize-BreakGlassReadiness -RunContext $RunContext -RawBreakGlassData $BgRaw.Data -NormalizedPrivilegedAccess $PrivilegedNormalized
        $AllFindings += Invoke-BreakGlassFindingRules -RunContext $RunContext -NormalizedBreakGlass $BgNormalized
    }

    if ($Config.Collectors.DefenderPhishing) {
        $PhishRaw = Collect-DefenderPhishing -RunContext $RunContext -Config $Config -SkipExchangeConnect:($SkipGraphConnect -or $SkipExchangeConnect)
        $PhishNormalized = Normalize-DefenderPhishing -RunContext $RunContext -RawDefenderData $PhishRaw.Data
        $AllFindings += Invoke-DefenderPhishingFindingRules -RunContext $RunContext -NormalizedDefenderPhishing $PhishNormalized
    }

    if ($Config.Collectors.EmailAuthentication) {
        $EmailAuthRaw = Collect-EmailAuthentication -RunContext $RunContext -Config $Config -SkipExchangeConnect:($SkipGraphConnect -or $SkipExchangeConnect)
        $EmailAuthNormalized = Normalize-EmailAuthentication -RunContext $RunContext -RawEmailAuthData $EmailAuthRaw.Data
        $AllFindings += Invoke-EmailAuthenticationFindingRules -RunContext $RunContext -NormalizedEmailAuthentication $EmailAuthNormalized
    }

    if ($Config.Collectors.OAuthConsent) {
        $OAuthRaw = Collect-OAuthConsent -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $OAuthNormalized = Normalize-OAuthConsent -RunContext $RunContext -RawOAuthData $OAuthRaw.Data
        $AllFindings += Invoke-OAuthConsentFindingRules -RunContext $RunContext -NormalizedOAuthConsent $OAuthNormalized
    }

    if ($Config.Collectors.CrossTenantAccess) {
        $XtapRaw = Collect-CrossTenantAccess -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $XtapNormalized = Normalize-CrossTenantAccess -RunContext $RunContext -RawCrossTenantData $XtapRaw.Data
        $AllFindings += Invoke-CrossTenantAccessFindingRules -RunContext $RunContext -NormalizedCrossTenantAccess $XtapNormalized
    }

    if ($Config.Collectors.MailboxPersistence) {
        $MailboxRaw = Collect-MailboxPersistence -RunContext $RunContext -Config $Config -SkipExchangeConnect:($SkipGraphConnect -or $SkipExchangeConnect)
        $AcceptedDomainsForMailbox = @()
        try {
            if ($TenantResult -and $TenantResult.Data -and $TenantResult.Data.Domains) {
                $AcceptedDomainsForMailbox = @($TenantResult.Data.Domains | ForEach-Object { $_.id })
            }
        } catch {}
        $MailboxNormalized = Normalize-MailboxPersistence -RunContext $RunContext -RawMailboxData $MailboxRaw.Data -AcceptedDomains $AcceptedDomainsForMailbox
        $AllFindings += Invoke-MailboxPersistenceFindingRules -RunContext $RunContext -NormalizedMailboxPersistence $MailboxNormalized
    }

    if ($Config.Collectors.IntuneCompliance) {
        $IntuneRaw = Collect-IntuneCompliance -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $IntuneNormalized = Normalize-IntuneCompliance -RunContext $RunContext -RawIntuneComplianceData $IntuneRaw.Data
        $AllFindings += Invoke-IntuneComplianceFindingRules -RunContext $RunContext -NormalizedIntuneCompliance $IntuneNormalized
    }

    if ($Config.Collectors.IntuneAppProtection) {
        $MamRaw = Collect-IntuneAppProtection -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $MamNormalized = Normalize-IntuneAppProtection -RunContext $RunContext -RawAppProtectionData $MamRaw.Data
        $AllFindings += Invoke-IntuneAppProtectionFindingRules -RunContext $RunContext -NormalizedAppProtection $MamNormalized
    }

    if ($Config.Collectors.PurviewProtection) {
        $PurviewRaw = Collect-PurviewProtection -RunContext $RunContext -Config $Config -SkipPurviewConnect:($SkipGraphConnect -or $SkipPurviewConnect)
        $PurviewNormalized = Normalize-PurviewProtection -RunContext $RunContext -RawPurviewData $PurviewRaw.Data
        $AllFindings += Invoke-PurviewProtectionFindingRules -RunContext $RunContext -NormalizedPurviewProtection $PurviewNormalized
    }

    if ($Config.Collectors.AuditReadiness) {
        $AuditRaw = Collect-AuditReadiness -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect -SkipExchangeConnect:($SkipGraphConnect -or $SkipExchangeConnect)
        $AuditNormalized = Normalize-AuditReadiness -RunContext $RunContext -RawAuditData $AuditRaw.Data
        $AllFindings += Invoke-AuditReadinessFindingRules -RunContext $RunContext -NormalizedAuditReadiness $AuditNormalized
    }

    if ($Config.Collectors.ExecutiveProtection) {
        $ExecRaw = Collect-ExecutiveProtection -RunContext $RunContext -Config $Config -SkipGraphConnect:$SkipGraphConnect
        $ExecNormalized = Normalize-ExecutiveProtection `
            -RunContext $RunContext `
            -RawExecutiveData $ExecRaw.Data `
            -NormalizedAuthenticationMethods $AuthNormalized `
            -NormalizedMailboxPersistence $MailboxNormalized `
            -NormalizedOAuthConsent $OAuthNormalized `
            -NormalizedConditionalAccess $CaNormalized

        $AllFindings += Invoke-ExecutiveProtectionFindingRules -RunContext $RunContext -NormalizedExecutiveProtection $ExecNormalized
    }
}
catch {
    Write-AssessmentLog -RunContext $RunContext -Level "ERROR" -Message "Assessment execution failed: $($_.Exception.Message)"
    throw
}
finally {
    if ($Config.GenerateCsvFindings) {
        New-FindingsCsv -RunContext $RunContext -Findings $AllFindings
    }

    if ($Config.GenerateMarkdownReport) {
        New-MarkdownReport -RunContext $RunContext -Config $Config -Findings $AllFindings
    }

    if ($Config.GenerateEvidenceManifest) {
        New-EvidenceManifest -RunContext $RunContext
    }

    Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Assessment run complete."
    Write-Host "Assessment complete. Output path: $($RunContext.OutputRoot)"
}
