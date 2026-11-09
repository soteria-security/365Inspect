$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MFAEmailEnabled {
    Try {
        $authMethods = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/authenticationMethodsPolicy").AuthenticationMethodConfigurations |
        Where-Object { $_.'@odata.type' -eq '#microsoft.graph.emailAuthenticationMethodConfiguration' }

        If (($authMethods.State -eq "enabled") -and ($authMethods.allowExternalIdToUseEmailOtp -ne 'disabled')) {
            $finding.AffectedObjects = "Email OTP authentication is enabled and external identity OTP is not restricted on the tenant."
        }

        If ($finding.AffectedObjects.Count -gt 0) {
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

Return Inspect-MFAEmailEnabled