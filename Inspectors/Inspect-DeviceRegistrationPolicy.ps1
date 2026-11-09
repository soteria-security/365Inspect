$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DeviceRegistrationPolicy {
    Try {
        $policy = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/deviceRegistrationPolicy"

        $caPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value | Where-Object { $_.conditions.applications.includeUserActions -eq 'urn:user:registerdevice' }

        # Policy Applied To Settings: 1 = Everyone, 2 = Selected Users and Groups, 3 = None
        $aadJoinAppliedTo = switch ($policy.azureADJoin.allowedToJoin.'@odata.type') {
            '#microsoft.graph.allDeviceRegistrationMembership' { "All Users" }
            '#microsoft.graph.enumeratedDeviceRegistrationMembership' { "Selected Users and Groups" }
            '#microsoft.graph.noDeviceRegistrationMembership' { "None" }
        }

        $aadRegisterAppliedTo = switch ($policy.azureADRegistration.allowedToRegister.'@odata.type') {
            '#microsoft.graph.allDeviceRegistrationMembership' { "All Users" }
            '#microsoft.graph.enumeratedDeviceRegistrationMembership' { "Selected Users and Groups" }
            '#microsoft.graph.noDeviceRegistrationMembership' { "None" }
        }

        # MFA Required Settings: 0 = False; 1 = True
        $mfaRequired = switch ($policy.multiFactorAuthConfiguration) {
            'notRequired' { 'False' }
            'required' { 'True' }
            'notRequired' { 'False' }
            'required' { 'True' }
        }

        # Policy allowed users and groups
        $azureAdJoinUsers = [System.Collections.Generic.List[Object]]::new()
        $azureAdJoinGroups = [System.Collections.Generic.List[Object]]::new()
        $azureADRegisterUsers = [System.Collections.Generic.List[Object]]::new()
        $azureADRegisterGroups = [System.Collections.Generic.List[Object]]::new()

        $AzureADJoin = [PSCustomObject]@{
            AppliesTo         = $aadJoinAppliedTo
            AdminConfigurable = $policy.azureADJoin.isAdminConfigurable
            AllowedUsers      = $null
            AllowedGroups     = $null
        }

        $AzureADRegister = [PSCustomObject]@{
            AppliesTo         = $aadRegisterAppliedTo
            AdminConfigurable = $policy.azureADRegistration.isAdminConfigurable
            AllowedUsers      = $null
            AllowedGroups     = $null
        }

        # Selected Users and Groups
        If ($aadJoinAppliedTo -eq 'Selected Users and Groups') {
            If ([string]::IsNullOrWhiteSpace($policy.azureADJoin.allowedUsers) -eq $false) {
                foreach ($user in $policy.azureADJoin.allowedUsers) {
                    $azureAdJoinUsers.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$user").displayName)
                }
            }

            If ([string]::IsNullOrWhiteSpace($policy.azureADJoin.allowedGroups) -eq $false) {
                foreach ($group in $policy.azureADJoin.allowedGroups) {
                    $azureAdJoinGroups.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$group").displayName)
                }
            }

            $AzureADJoin.AllowedUsers = $azureAdJoinUsers -join ','
            $AzureADJoin.AllowedGroups = $azureAdJoinGroups -join ','
        }

        If ($aadRegisterAppliedTo -eq 'Selected Users and Groups') {
            If ([string]::IsNullOrWhiteSpace($policy.azureADRegistration.allowedUsers) -eq $false) {
                foreach ($user in $policy.azureADRegistration.allowedUsers) {
                    $azureAdRegisterUsers.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$user").displayName)
                }
            }

            If ([string]::IsNullOrWhiteSpace($policy.azureADRegistration.allowedGroups) -eq $false) {
                foreach ($group in $policy.azureADRegistration.allowedGroups) {
                    $azureAdRegisterGroups.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$group").displayName)
                }
            }

            $AzureADRegister.AllowedUsers = $azureADRegisterUsers -join ','
            $AzureADRegister.AllowedGroups = $azureADRegisterGroups -join ','
        }

        If ($caPolicy) {
            $deviceMFA = 'Managed by Conditional Access'
        }`
            Else {
            $deviceMFA = $mfaRequired
        }

        $result = [pscustomobject]@{
            'Policy Name'                                             = $policy.displayName
            'Azure AD Join Allowed Users'                             = ''
            'Azure AD Join Allowed Groups'                            = ''
            'Azure AD Register Allowed Users'                         = ''
            'Azure AD Register Allowed Groups'                        = ''
            'Multifactor Authentication Required to Register Devices' = $deviceMFA
            'Azure AD Device Registration Quota'                      = $policy.userDeviceQuota
        }

        # Azure AD Device Join
        If ($aadJoinAppliedTo -eq 'Selected Users and Groups') {
            If ($AzureADJoin.AllowedUsers) {
                $result.'Azure AD Join Allowed Users' = $AzureADJoin.AllowedUsers
            }
            If ($AzureADJoin.AllowedGroups) {
                $result.'Azure AD Join Allowed Groups' = $AzureADJoin.AllowedGroups
            }
        }`
            ElseIf ($aadJoinAppliedTo -eq 'All Users') {
            $result.'Azure AD Join Allowed Users' = 'All Users'
        }`
            ElseIf ($aadJoinAppliedTo -eq 'None') {
            $result.'Azure AD Join Allowed Users' = 'None'
        }

        # Azure AD Device Registration
        If ($aadRegisterAppliedTo -eq 'Selected Users and Groups') {
            If ($AzureADRegister.AllowedUsers) {
                $result.'Azure AD Register Allowed Users' = $AzureADRegister.AllowedUsers
            }
            If ($AzureADRegister.AllowedGroups) {
                $result.'Azure AD Register Allowed Groups' = $AzureADRegister.AllowedGroups
            }
        }`
            ElseIf ($aadRegisterAppliedTo -eq 'All Users') {
            $result.'Azure AD Register Allowed Users' = 'All Users'
        }`
            ElseIf ($aadRegisterAppliedTo -eq 'None') {
            $result.'Azure AD Register Allowed Users' = 'None'
        }

        $message = [System.Collections.Generic.List[Object]]::new()

        $message.Add("Policy Name: $($result.'Policy Name')")
        $message.Add("Azure AD Join Allowed Users: $($result.'Azure AD Join Allowed Users')")
        $message.Add("Azure AD Join Allowed Groups: $($result.'Azure AD Join Allowed Groups')")
        $message.Add("Azure AD Register Allowed Users: $($result.'Azure AD Register Allowed Users')")
        $message.Add("Azure AD Register Allowed Groups: $($result.'Azure AD Register Allowed Groups')")
        $message.Add("Multifactor Authentication Required to Register Devices: $($result.'Multifactor Authentication Required to Register Devices')")
        $message.Add("Azure AD Device Registration Quota: $($result.'Azure AD Device Registration Quota')")

        $finding.AffectedObjects = $message

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString()
        $exception = $_.Exception
        $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line
        $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath
        $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
Return $null
    }
}

return Inspect-DeviceRegistrationPolicy
