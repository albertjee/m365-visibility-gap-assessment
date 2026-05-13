function New-MarkdownReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [Parameter(Mandatory)]
        [object]$Config,

        [object[]]$Findings
    )

    $ReportPath = Join-Path $RunContext.ReportsPath "M365VisibilityGapAssessment.md"

    $SevOrder = @{
        "Critical" = 1
        "High" = 2
        "Medium" = 3
        "Low" = 4
        "Informational" = 5
    }

    $Critical = @($Findings | Where-Object Severity -eq "Critical").Count
    $High = @($Findings | Where-Object Severity -eq "High").Count
    $Medium = @($Findings | Where-Object Severity -eq "Medium").Count
    $Low = @($Findings | Where-Object Severity -eq "Low").Count
    $Info = @($Findings | Where-Object Severity -eq "Informational").Count

    $ExecutiveScorecardPath = Join-Path $RunContext.ReportsPath "executive-scorecard.json"
    $ExecutiveScorecard = $null
    if (Test-Path $ExecutiveScorecardPath) {
        try { $ExecutiveScorecard = Get-Content $ExecutiveScorecardPath -Raw | ConvertFrom-Json } catch {}
    }

    $Lines = @()
    $Lines += "# Microsoft 365 Visibility Gap Assessment"
    $Lines += ""
    $Lines += "**Client:** $($Config.ClientName)"
    $Lines += "**Assessment Run ID:** $($RunContext.AssessmentRunId)"
    $Lines += "**Generated UTC:** $((Get-Date).ToUniversalTime().ToString("o"))"
    $Lines += "**Revision:** Rev 1.1 v0.9"
    $Lines += ""
    $Lines += "## Executive Summary"
    $Lines += ""
    $Lines += "This read-only assessment separates Microsoft 365 security features that exist from security controls that are actually enforced, scoped, monitored, and evidenced."
    $Lines += ""
    $Lines += "> The tenant is not under-protected because Microsoft lacks the controls. It is under-protected where those controls are not enforced, scoped, monitored, proven, or resilient to bypass."
    $Lines += ""
    $Lines += "## License and Permission Visibility Statement"
    $Lines += ""
    $Lines += "This report distinguishes missing controls from controls that were not assessable due to license, permission, module, or collection limitations. Absence of a finding does not imply absence of risk."
    $Lines += ""

    $Lines += "## C-Suite Phishing Exposure Summary"
    $Lines += ""
    if ($ExecutiveScorecard) {
        $Lines += "- **Executive group configured:** $($ExecutiveScorecard.ExecutiveGroupName)"
        $Lines += "- **Executive group found:** $($ExecutiveScorecard.ExecutiveGroupFound)"
        $Lines += "- **Executives discovered:** $($ExecutiveScorecard.ExecutiveCount)"
        $Lines += "- **High-risk executive rows:** $($ExecutiveScorecard.HighRiskExecutiveCount)"
        $Lines += "- **Partial-risk executive rows:** $($ExecutiveScorecard.PartialExecutiveCount)"
        $Lines += ""
        $Lines += "| Executive | UPN | Score | Risk Reasons |"
        $Lines += "|---|---|---|---|"
        foreach ($Row in @($ExecutiveScorecard.ScoreRows | Select-Object -First 15)) {
            $Lines += "| $($Row.DisplayName) | $($Row.UserPrincipalName) | $($Row.Score) | $($Row.RiskReasons) |"
        }
        $Lines += ""
    }
    else {
        $Lines += "Executive scorecard was not generated in this run."
        $Lines += ""
    }

    $Lines += "## Identity and Session Resilience Summary"
    $Lines += ""
    $IdentityDomains = @("Conditional Access","MFA and Authentication Strength","Privileged Access","Break-Glass Account Resilience","Executive Protection")
    $IdentityFindings = @($Findings | Where-Object { $IdentityDomains -contains $_.Domain })
    $Lines += "- **Identity-related findings:** $($IdentityFindings.Count)"
    $Lines += "- **Critical identity-related findings:** $(@($IdentityFindings | Where-Object Severity -eq 'Critical').Count)"
    $Lines += "- **High identity-related findings:** $(@($IdentityFindings | Where-Object Severity -eq 'High').Count)"
    $Lines += ""

    $Lines += "## Cross-Tenant Exposure Summary"
    $Lines += ""
    $XtapFindings = @($Findings | Where-Object Domain -eq "Cross-Tenant Access")
    $Lines += "- **Cross-tenant findings:** $($XtapFindings.Count)"
    $Lines += "- **High cross-tenant findings:** $(@($XtapFindings | Where-Object Severity -eq 'High').Count)"
    $Lines += ""

    $Lines += "## Evidence Readiness Summary"
    $Lines += ""
    $AuditFindings = @($Findings | Where-Object Domain -eq "Audit and Evidence Readiness")
    $Lines += "- **Audit/evidence findings:** $($AuditFindings.Count)"
    $Lines += "- **Medium or higher audit/evidence findings:** $(@($AuditFindings | Where-Object { $_.Severity -in @('Critical','High','Medium') }).Count)"
    $Lines += ""

    $Lines += "## Finding Summary"
    $Lines += ""
    $Lines += "| Severity | Count |"
    $Lines += "|---|---:|"
    $Lines += "| Critical | $Critical |"
    $Lines += "| High | $High |"
    $Lines += "| Medium | $Medium |"
    $Lines += "| Low | $Low |"
    $Lines += "| Informational | $Info |"
    $Lines += ""
    $Lines += "## Findings by Domain"
    $Lines += ""

    $Domains = @($Findings | Select-Object -ExpandProperty Domain -Unique | Sort-Object)
    foreach ($Domain in $Domains) {
        $Lines += "### $Domain"
        $Lines += ""
        $DomainFindings = @($Findings | Where-Object Domain -eq $Domain | Sort-Object @{Expression={$SevOrder[$_.Severity]}}, FindingId)
        foreach ($Finding in $DomainFindings) {
            $Lines += "#### $($Finding.FindingId) — $($Finding.Title)"
            $Lines += ""
            $Lines += "- **Severity:** $($Finding.Severity)"
            $Lines += "- **Status:** $($Finding.Status)"
            $Lines += "- **Observation:** $($Finding.Observation)"
            $Lines += "- **Risk:** $($Finding.Risk)"
            $Lines += "- **Recommendation:** $($Finding.Recommendation)"
            $Lines += "- **Evidence:** $($Finding.EvidenceFile)"
            if ($Finding.Limitation) { $Lines += "- **Limitation:** $($Finding.Limitation)" }
            if ($Finding.ConsultantNote) { $Lines += "- **Consultant Note:** $($Finding.ConsultantNote)" }
            $Lines += ""
        }
    }

    if (-not $Findings -or $Findings.Count -eq 0) {
        $Lines += "No findings were generated in this scaffold run."
        $Lines += ""
    }

    $Lines += "## Prioritized Remediation Roadmap"
    $Lines += ""
    $Lines += "This scaffold report groups findings but does not yet generate a full 30/60/90 day remediation plan. Future builds will add roadmap generation based on severity, blast radius, and implementation dependency."
    $Lines += ""
    $Lines += "## Limitations and Assumptions"
    $Lines += ""
    $Lines += "- This is a Rev 1.1 v0.9 scaffold output."
    $Lines += "- Not all collector logic has been live-tenant validated."
    $Lines += "- Absence of a finding does not imply absence of risk."
    $Lines += "- License and permission limitations must be reviewed before client delivery."
    $Lines += "- Executive scorecard correlation is heuristic and requires human review."
    $Lines += ""
    $Lines += "## Evidence Appendix"
    $Lines += ""
    $Lines += "See `output/evidence/evidence-manifest.csv` when generated."

    $Lines -join "`n" | Out-File -FilePath $ReportPath -Encoding utf8

    Write-AssessmentLog -RunContext $RunContext -Level "INFO" -Message "Markdown report generated: $ReportPath"
}
