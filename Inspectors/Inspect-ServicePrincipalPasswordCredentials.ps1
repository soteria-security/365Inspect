$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-ServicePrincipalPasswordCredentials {
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals")

        if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }

        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        }

        $servicePrincipals = $servicePrincipals | Where-Object { $_.passwordCredentials.KeyId }

        ForEach ($sp in $servicePrincipals) {
            $result = [PSCustomObject]@{
                Name  = $sp.displayName
                Prop  = [PSCustomObject]@{
                    ServicePrincipalType  = $sp.servicePrincipalType
                    AssociatedApplication = $sp.appDisplayName
                    AppId                 = $sp.appId
                    Credential            = [PSCustomObject]@{
                    }
                }
                State = ''
            }

            $credentials = $sp.passwordCredentials

            $count = 0

            Foreach ($credential in $credentials) {
                $count++

                $result.Prop.Credential | Add-Member -MemberType NoteProperty -Name "CredentialName$count" -Value $($credential.displayName)
                $result.Prop.Credential | Add-Member -MemberType NoteProperty -Name "ValidFrom$count" -Value $($credential.startDateTime)
                $result.Prop.Credential | Add-Member -MemberType NoteProperty -Name "ValidTo$count" -Value $($credential.endDateTime)
            }

            $results.Add($result)
        }

        $finding.AffectedObjects = $results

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

Return Inspect-ServicePrincipalPasswordCredentials
