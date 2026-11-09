$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-AppPasswords {
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        $apps = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/applications").value | Where-Object { $null -ne $_.passwordCredentials.KeyId }

        ForEach ($app in $apps) {
            $result = [PSCustomObject]@{
                Name  = $app.displayName
                Prop  = [PSCustomObject]@{
                    CredentialName = $null
                    KeyID          = $null
                    ValidFrom      = $null
                    ValidTo        = $null
                    ExpiringIn     = $null
                    Hint           = $null
                }
                State = ''
            }

            $credentials = $app.passwordCredentials

            Foreach ($credential in $credentials) {
                $result.Prop.CredentialName = $credential.displayName
                $result.Prop.KeyID = $credential.keyId
                $result.Prop.ValidFrom = $credential.startDateTime
                $result.Prop.ValidTo = $credential.endDateTime
                $result.Prop.ExpiringIn = "$(($credential.endDateTime - (Get-Date)).Days) days"
                $result.Prop.Hint = $credential.hint
            }

            $results.Add($result)
        }

        If ($results) {
            $finding.AffectedObjects = $results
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

Return Inspect-AppPasswords
