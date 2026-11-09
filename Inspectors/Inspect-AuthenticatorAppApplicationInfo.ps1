$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AuthenticatorAppApplicationInfo {
    Try {
        $authMethods = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/authenticationMethodsPolicy").AuthenticationMethodConfigurations | Where-Object { ($_.State -eq "enabled") -and ($_.Id -eq 'MicrosoftAuthenticator') }

        $features = ($authMethods).featureSettings
        $appInfo = $features.displayAppInformationRequiredState
        $appInfoState = [string]$appInfo.State

        If (($appInfoState -eq 'disabled') -or ($appInfoState -eq 'default')) {

            $result = [PSCustomObject]@{
                Name  = "Authenticator App App Information"
                Prop  = [PSCustomObject]@{
                    ConfiguredState = $appInfoState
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

return Inspect-AuthenticatorAppApplicationInfo
