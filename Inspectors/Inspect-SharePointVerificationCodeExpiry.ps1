$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-SharePointVerificationCodeExpiry {
    Try {
        $tenant = Get-PnPTenant

        # Only applicable when external sharing is enabled (Anyone / New & existing guests /
        # Existing guests). When sharing is Disabled the control does not apply.
        If ($tenant.SharingCapability -ne 'Disabled') {

            # SharePoint One-Time Passcode (the email verification code governed by EmailAttestation*)
            # is retiring (MC1243549); external authentication transitions to Microsoft Entra B2B.
            # When Entra B2B integration is enabled, the EmailAttestation reauthentication control no
            # longer governs external-recipient access lifetime, so evaluating it would report a false
            # posture. In that state external access is governed by Entra B2B guest lifecycle and
            # Conditional Access, which are covered by the guest and Conditional Access inspectors.
            # EnableAzureADB2BIntegration is read defensively because the notice states the toggle stops
            # controlling behavior and is removed during the transition (treat absent/null as on).
            $b2bIntegration = $null
            $errorMark = $Error.Count
            Try { $b2bIntegration = $tenant.EnableAzureADB2BIntegration } Catch { }
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            $usesEntraB2B = ($b2bIntegration -eq $true) -or ($null -eq $b2bIntegration)

            If (-not $usesEntraB2B) {
                $required = $tenant.EmailAttestationRequired
                $days = $tenant.EmailAttestationReAuthDays

                # Compliant only when verification-code reauthentication is required AND the
                # reauthentication interval is 30 days or less.
                If (-NOT (($required -eq $true) -and ($days -le 30))) {
                    $finding.AffectedObjects = "Verification code reauthentication is not limited to 30 days - EmailAttestationRequired: $($required), EmailAttestationReAuthDays: $($days) (SharingCapability: $($tenant.SharingCapability))"
                }
            }
        }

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

return Inspect-SharePointVerificationCodeExpiry
