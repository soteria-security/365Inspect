$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-AppPasswords {
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        $apps = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/applications").value | Where-Object { $null -ne $_.passwordCredentials.KeyId }

        ForEach ($app in $apps) {
            # Prop is an array of per-credential groups (labeled by CredentialName in the report
            # and diff engine) so apps with multiple client secrets report every credential;
            # a single mutated Prop object previously kept only the last secret.
            $credentialProps = [System.Collections.Generic.List[Object]]::new()

            Foreach ($credential in $app.passwordCredentials) {
                $credentialProps.Add([PSCustomObject]@{
                        CredentialName = if ([string]::IsNullOrWhiteSpace($credential.displayName)) { 'None' } else { $credential.displayName }
                        KeyID          = $credential.keyId
                        ValidFrom      = $credential.startDateTime
                        ValidTo        = $credential.endDateTime
                        ExpiringIn     = "$(($credential.endDateTime - (Get-Date)).Days) days"
                        Hint           = if ([string]::IsNullOrWhiteSpace($credential.hint)) { 'None' } else { $credential.hint }
                    }) | Out-Null
            }

            $result = [PSCustomObject]@{
                Name  = $app.displayName
                Prop  = $credentialProps.ToArray()
                State = ''
            }

            $results.Add($result)
        }

        If ($results) {
            $finding.AffectedObjects = $results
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

Return Inspect-AppPasswords
