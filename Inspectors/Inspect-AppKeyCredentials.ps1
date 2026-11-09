$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-AppKeyCredentials {
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        $applications = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/applications")

        if ($null -ne $query.Value) { $applications.AddRange($query.Value) }
        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            if ($null -ne $query.Value) { $applications.AddRange($query.Value) }
        }

        $applications = $applications | Where-Object { $_.keyCredentials.KeyId }

        ForEach ($app in $applications) {
            $credentials = $app.keyCredentials

            $credentialProps = [System.Collections.Generic.List[Object]]::new()

            foreach ($credential in $credentials) {
                $credentialProps.Add([pscustomobject]@{
                    CredentialName = $($credential.displayName)
                    Type           = $($credential.type)
                    Usage          = $($credential.usage)
                    ValidFrom      = $($credential.startDateTime)
                    ValidTo        = $($credential.endDateTime)
                    ExpiringIn     = "$(($credential.endDateTime - (Get-Date)).Days) days"
                })
            }

            $message = [PSCustomObject]@{
                Name  = $app.displayName
                Prop  = $credentialProps
                State = ''
            }

            $results.Add($message)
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

Return Inspect-AppKeyCredentials
