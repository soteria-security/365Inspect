$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MFAEmailOTPEnabled {
    Try {
        $self_serve_reset_enabled = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/authorizationPolicy").Value.AllowedToUseSspr

        # Only flag if SSPR is also disabled — if SSPR is on, Email MFA is required and 00094 covers the external OTP exposure separately
        If (-NOT $self_serve_reset_enabled) {
            $authMethods = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/authenticationMethodsPolicy").AuthenticationMethodConfigurations |
            Where-Object { $_.'@odata.type' -eq '#microsoft.graph.emailAuthenticationMethodConfiguration' }

            If (($authMethods.State -eq "enabled") -and ($authMethods.allowExternalIdToUseEmailOtp -eq 'disabled')) {
                $result = [PSCustomObject]@{
                    Name  = "Email MFA method is enabled on the tenant with no active use case (SSPR is disabled and external OTP is restricted)."
                    Prop  = [PSCustomObject]@{
                        'EmailMFAState'                = $authMethods.State
                        'AllowExternalIdToUseEmailOtp' = $authMethods.allowExternalIdToUseEmailOtp
                        'SelfServeResetEnabled'        = $self_serve_reset_enabled
                    }
                    State = ''
                }

                $finding.AffectedObjects = $result
            }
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

Return Inspect-MFAEmailOTPEnabled