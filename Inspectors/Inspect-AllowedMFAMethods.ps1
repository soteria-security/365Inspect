$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Resolve-TelephonyProviderSummary {
    # An absent telecomProviderSettings value is Unknown, never "no provider configured". The
    # property is documented on Graph v1.0 and beta but is absent from the published metadata as of
    # 2026-11-02, and Microsoft documents no value for an unconfigured tenant.
    # https://learn.microsoft.com/en-us/graph/api/resources/telecomprovidersettings?view=graph-rest-1.0
    Param($Configuration)

    $settings = $Configuration.telecomProviderSettings
    If ($null -eq $settings) {
        Return 'Unknown - no telecom provider settings were returned, which Microsoft does not document for an unconfigured tenant'
    }
    If ($settings.isEvaluationModeEnabled -eq $true) {
        Return "Configured, evaluation mode, routing $($settings.migrationPercentage) percent"
    }
    Return "Configured, routing $($settings.migrationPercentage) percent"
}

Function Inspect-AllowedMFAMethods {
    Try {
        $authMethods = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/authenticationMethodsPolicy").AuthenticationMethodConfigurations | Where-Object { $_.State -eq "enabled" }

        $allowedMethods = [System.Collections.Generic.List[Object]]::new()

        $results = [System.Collections.Generic.List[Object]]::new()

        foreach ($method in $authMethods) {
            $MethodAuthType = $null
            $var = $null

            switch ($method."@odata.type") {
                '#microsoft.graph.fido2AuthenticationMethodConfiguration' {
                    $MethodAuthType = 'Fido2'
                    $var = @{
                        isSelfServiceRegistrationAllowed = $method.isSelfServiceRegistrationAllowed
                        isAttestationEnforced            = $method.isAttestationEnforced
                        keyRestrictions_isEnforced       = $method.keyRestrictions.isEnforced
                        keyRestrictions_enforcementType  = $method.keyRestrictions.enforcementType
                        keyRestrictions_aaGuids          = $method.keyRestrictions.aaGuids
                    }
                }

                '#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration' {
                    $MethodAuthType = 'Authenticator App'
                    $var = @{
                        companionAppAllowedState                = $method.featureSettings.companionAppAllowedState
                        numberMatchingRequiredState             = $method.featureSettings.numberMatchingRequiredState
                        displayAppInformationRequiredState      = $method.featureSettings.displayAppInformationRequiredState
                        displayLocationInformationRequiredState = $method.featureSettings.displayLocationInformationRequiredState
                    }
                }

                '#microsoft.graph.smsAuthenticationMethodConfiguration' {
                    $MethodAuthType = 'SMS'
                    $var = @{
                        Id                 = $method.Id
                        TelephonyProvider  = (Resolve-TelephonyProviderSummary -Configuration $method)
                        Retirement         = 'Microsoft-provided SMS and voice retire 2027-02-01 for all users except Global Administrators and external users, who follow 2027-07-01. Public cloud only.'
                    }
                }

                # SOTERIA-VERIFIED 2026-11-02: voice was absent from this switch, so a tenant with
                # voice calls enabled reported an inventory that did not mention it and could not
                # reach the weak-method branch. voiceAuthenticationMethodConfiguration carries
                # isOfficePhoneAllowed on v1.0 and beta, and telecomProviderSettings is documented
                # on both alongside the SMS configuration.
                # https://learn.microsoft.com/en-us/graph/api/resources/voiceauthenticationmethodconfiguration
                '#microsoft.graph.voiceAuthenticationMethodConfiguration' {
                    $MethodAuthType = 'Voice'
                    $var = @{
                        Id                  = $method.Id
                        isOfficePhoneAllowed = $method.isOfficePhoneAllowed
                        TelephonyProvider   = (Resolve-TelephonyProviderSummary -Configuration $method)
                        Retirement          = 'Microsoft-provided SMS and voice retire 2027-02-01 for all users except Global Administrators and external users, who follow 2027-07-01. Public cloud only.'
                    }
                }

                '#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration' {
                    $MethodAuthType = 'TAP'
                    $var = @{
                        defaultLifetimeInMinutes = $method.defaultLifetimeInMinutes
                        defaultLength            = $method.defaultLength
                        minimumLifetimeInMinutes = $method.minimumLifetimeInMinutes
                        maximumLifetimeInMinutes = $method.maximumLifetimeInMinutes
                        isUsableOnce             = $method.isUsableOnce
                    }
                }

                '#microsoft.graph.emailAuthenticationMethodConfiguration' {
                    $MethodAuthType = 'Email'
                    $var = @{
                        allowExternalIdToUseEmailOtp = $method.allowExternalIdToUseEmailOtp
                    }
                }

                '#microsoft.graph.x509CertificateAuthenticationMethodConfiguration' {
                    $MethodAuthType = 'Certificate'
                    $var = @{
                        certificateUserBindings                  = $method.certificateUserBindings
                        x509CertificateAuthenticationDefaultMode = $method.authenticationModeConfiguration.x509CertificateAuthenticationDefaultMode
                        x509CertificateSingleFactor              = $method.authenticationModeConfiguration.x509CertificateSingleFactor
                        rules                                    = $method.authenticationModeConfiguration.rules
                    }
                }
            }

            if ($null -ne $MethodAuthType -and $null -ne $var) {
                $result = New-Object psobject
                $result | Add-Member -MemberType NoteProperty -name Method -Value $MethodAuthType -ErrorAction SilentlyContinue
                $result | Add-Member -MemberType NoteProperty -name MethodDetails -Value $var -ErrorAction SilentlyContinue

                $allowedMethods.Add($result)
            }
        }

        if ($allowedMethods.Count -gt 0) {
            Foreach ($object in $allowedMethods) {
                $message = [PSCustomObject]@{
                    Name  = $($object.Method)
                    Prop  = $($object.MethodDetails)
                    State = ''
                }

                $results.Add($message)
            }
        }

        If ($results.Count -ne 0) {
            $finding.AffectedObjects = $results
        }

        If (($results.Name -contains 'SMS') -or ($results.Name -contains 'TAP') -or ($results.Name -contains 'Voice')) {
            $discriminator = 'WeakMethodsEnabled'
        }
        Else {
            $discriminator = 'MethodsEnabled'
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            If ($discriminator -in @('MethodsEnabled')) { Return $null }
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-AllowedMFAMethods
