$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-ExternalMFAEmailEnabled {
    Try {
        $self_serve_reset_enabled = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/authorizationPolicy").Value.AllowedToUseSspr

        If (-NOT $self_serve_reset_enabled) {
            $authMethods = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/authenticationMethodsPolicy").AuthenticationMethodConfigurations | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.emailAuthenticationMethodConfiguration' }

            If (($authMethods.State -eq "enabled") -and ($authMethods.allowExternalIdToUseEmailOtp -ne 'disabled')) {
                $finding.AffectedObjects = "Email MFA method for external users is configured on the tenant."
            }
            Else {
                $finding.AffectedObjects = "Email MFA method is configured on the tenant. Self-service Password Reset is not enabled."
            }
        }
        Else {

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

Return Inspect-ExternalMFAEmailEnabled
