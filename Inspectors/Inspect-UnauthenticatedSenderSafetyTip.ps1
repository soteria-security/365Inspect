$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-UnauthenticatedSenderSafetyTip {
    Try {
        # SOTERIA-VERIFIED 2026-11-21: ungated. Unauthenticated sender indicators are part of the spoof
        # settings "available in anti-phishing policies for all cloud mailboxes" (Exchange Online
        # Protection), so no Defender for Office 365 entitlement is needed.
        # https://learn.microsoft.com/en-us/defender-office-365/anti-phishing-policies-about
        $disabledPolicies = [System.Collections.Generic.List[Object]]::new()
        $policies = Get-AntiPhishPolicy

        ForEach ($policy in $policies) {
            If (($policy.EnableUnauthenticatedSender -eq $false) -and ($policy.ImpersonationProtectionState -ne 'Off')) {
                $disabledPolicies.Add("Unauthenticated Sender Safety Tips disabled in policy $($policy.Id)")
            }
        }

        $finding.AffectedObjects = $disabledPolicies

        If (@($finding.AffectedObjects).Count -gt 0) {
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

return Inspect-UnauthenticatedSenderSafetyTip
