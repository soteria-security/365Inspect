$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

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
                        Id = $method.Id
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

Return Inspect-AllowedMFAMethods
