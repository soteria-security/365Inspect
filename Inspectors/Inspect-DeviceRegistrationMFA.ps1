$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DeviceRegistrationMFA {
    Try {
        $MFACAPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value | Where-Object { ($_.state -eq "Enabled") -and ($_.conditions.users.includeusers -eq 'All') -and ($_.conditions.applications.includeUserActions -eq 'urn:user:registerdevice') -and ($_.grantcontrols.builtincontrols -eq "Mfa") }

        If (! $MFACAPolicies) {
            $policy = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/deviceRegistrationPolicy"
            # MFA Required to Register or Join Devices to Azure AD
            $mfaRequired = switch ($policy.multiFactorAuthConfiguration) {
                '0' { 'False' }
                '1' { 'True' }
            }

            If ($mfaRequired -eq $false) {
                $finding.AffectedObjects = $mfaRequired
            }

            If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
                Return $finding
            }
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

return Inspect-DeviceRegistrationMFA
