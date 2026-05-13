function New-M365AssessmentFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$FindingId,
        [Parameter(Mandatory)][object]$RunContext,
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][string]$Title,
        [ValidateSet("Critical","High","Medium","Low","Informational")]
        [string]$Severity = "Informational",
        [ValidateSet("Effective","Partial","Visibility Only","Bypass Exposure","Missing","Not Licensed","Permission Limited","Collection Failed","Unknown","Not Assessed","Not Applicable")]
        [string]$Status = "Unknown",
        [string]$Observation = "",
        [string]$Risk = "",
        [string]$Recommendation = "",
        [string]$EvidenceSummary = "",
        [string]$EvidenceFile = "",
        [string]$EvidenceObjectId = "",
        [string]$CollectorState = "Completed",
        [string]$LicenseDependency = "",
        [string]$PermissionDependency = "",
        [string]$Limitation = "",
        [string]$ConsultantNote = ""
    )

    return [pscustomobject]@{
        FindingId = $FindingId
        AssessmentRunId = $RunContext.AssessmentRunId
        Domain = $Domain
        Title = $Title
        Severity = $Severity
        Status = $Status
        Observation = $Observation
        Risk = $Risk
        Recommendation = $Recommendation
        EvidenceSummary = $EvidenceSummary
        EvidenceFile = $EvidenceFile
        EvidenceObjectId = $EvidenceObjectId
        CollectorState = $CollectorState
        LicenseDependency = $LicenseDependency
        PermissionDependency = $PermissionDependency
        Limitation = $Limitation
        ConsultantNote = $ConsultantNote
    }
}
