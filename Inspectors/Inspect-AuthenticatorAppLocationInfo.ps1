$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AuthenticatorAppLocationInfo {
    Try {
        $authMethods = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/authenticationMethodsPolicy").AuthenticationMethodConfigurations | Where-Object { ($_.State -eq "enabled") -and ($_.Id -eq 'MicrosoftAuthenticator') }

        $features = ($authMethods).featureSettings
        $locationInfo = $features.displayLocationInformationRequiredState
        $locationState = [string]$locationInfo.State

        If (($locationState -eq 'disabled') -or ($locationState -eq 'default')) {

            $result = [PSCustomObject]@{
                Name  = "Authenticator App Location Information"
                Prop  = [PSCustomObject]@{
                    ConfiguredState = $locationState
                }
                State = ''
            }

            $finding.AffectedObjects = $result

            If (@($finding.AffectedObjects).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

return Inspect-AuthenticatorAppLocationInfo
