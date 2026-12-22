$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-ThirdPartyIntegratedAppPermission {
    Try {
        $adminConsent = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/adminConsentRequestPolicy" -ErrorAction Stop)

        If ($adminConsent.IsEnabled -eq $false) {
            $permissions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/authorizationPolicy").Value.defaultUserRolePermissions

            If ($permissions.AllowedToCreateApps -eq $true) {
                $finding.AffectedObjects = $permissions.AllowedToCreateApps
            }
        }
        Else {
            Return $null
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

return Inspect-ThirdPartyIntegratedAppPermission
