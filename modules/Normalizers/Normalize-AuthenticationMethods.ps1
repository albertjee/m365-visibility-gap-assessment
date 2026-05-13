function Normalize-AuthenticationMethods {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$RunContext,

        [object]$RawAuthenticationData,

        [object[]]$PrivilegedUsers = @(),

        [object[]]$ExecutiveUsers = @()
    )

    if ($null -eq $RawAuthenticationData) {
        $RawAuthenticationData = [pscustomobject]@{
            UserRegistrationDetails = @()
            AuthenticationMethodsPolicy = $null
        }
    }

    $PrivilegedIds = @($PrivilegedUsers | ForEach-Object { $_.UserId })
    $ExecutiveIds = @($ExecutiveUsers | ForEach-Object { $_.UserId })
    $Rows = @()

    foreach ($User in @($RawAuthenticationData.UserRegistrationDetails)) {
        $Methods = @($User.methodsRegistered)
        $Rows += [pscustomobject]@{
            UserId = $User.id
            UserPrincipalName = $User.userPrincipalName
            UserDisplayName = $User.userDisplayName
            IsAdmin = [bool]$User.isAdmin
            IsPrivileged = ($PrivilegedIds -contains $User.id)
            IsExecutive = ($ExecutiveIds -contains $User.id)
            IsMfaCapable = [bool]$User.isMfaCapable
            IsMfaRegistered = [bool]$User.isMfaRegistered
            IsPasswordlessCapable = [bool]$User.isPasswordlessCapable
            IsSsprCapable = [bool]$User.isSsprCapable
            DefaultMfaMethod = $User.defaultMfaMethod
            MethodsRegistered = ($Methods -join ";")
            HasSms = ($Methods -match "mobilePhone|sms")
            HasVoice = ($Methods -match "officePhone|voice")
            HasFido2 = ($Methods -match "fido2")
            HasWindowsHello = ($Methods -match "windowsHelloForBusiness")
            HasMicrosoftAuthenticator = ($Methods -match "microsoftAuthenticator")
            EvidenceFile = "output/raw/authentication-methods.json"
        }
    }

    Export-JsonSafe -InputObject $Rows -Path (Join-Path $RunContext.NormalizedPath "authentication-methods.normalized.json")
    return $Rows
}
