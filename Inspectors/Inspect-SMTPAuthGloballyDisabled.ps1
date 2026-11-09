$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SMTPAuthGloballyDisabled {
    Try {
        # Query Security defaults to see if it's enabled. If it is, skip this check.
        $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")
        If ($secureDefault.IsEnabled -eq $false) {
            If (Get-TransportConfig | Where-Object { !$_.SmtpClientAuthenticationDisabled }) {
                $finding.AffectedObjects = "SmtpClientAuthenticationDisabled: $((Get-TransportConfig).SmtpClientAuthenticationDisabled)"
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

return Inspect-SMTPAuthGloballyDisabled
