$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-SMTPAuthGloballyDisabled {
    Try {
        # Security Defaults blocks legacy authentication including SMTP AUTH, which downgrades
        # severity but does not suppress the finding: the transport-level setting remains enabled
        # and takes effect again if Security Defaults is turned off.
        $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")

        If (Get-TransportConfig | Where-Object { !$_.SmtpClientAuthenticationDisabled }) {
            $finding.AffectedObjects = "SmtpClientAuthenticationDisabled: $((Get-TransportConfig).SmtpClientAuthenticationDisabled)"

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

return Inspect-SMTPAuthGloballyDisabled
