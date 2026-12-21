$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-ServicePrincipalKeyCredentials {
    Try {
        $results = [System.Collections.ArrayList]::new()

        $servicePrincipals = [System.Collections.ArrayList]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals")

        $servicePrincipals.AddRange(($query).Value) | Out-Null

        if ($query.'@odata.nextlink') {
            $request = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            $servicePrincipals.AddRange($request.Value) | Out-Null
            while ($null -ne $request.'@odata.nextlink') {
                $request = (Invoke-GraphRequest -Method GET -Uri "$($request.'@odata.nextlink')")
                $servicePrincipals.AddRange($request.Value) | Out-Null
            }
        }

        $servicePrincipals = $servicePrincipals | Where-Object { $_.keyCredentials.KeyId }

        ForEach ($sp in $servicePrincipals) {
            $result = [PSCustomObject]@{
                Name  = $sp.displayName
                Prop  = [PSCustomObject]@{
                    ServicePrincipalType  = $sp.servicePrincipalType
                    AssociatedApplication = if ([string]::IsNullOrWhiteSpace($sp.appDisplayName)) { 'None (external application)' } else { $sp.appDisplayName }
                    AppId                 = $sp.appId
                    CredentialDetails     = @()    # array of PSCustomObject for each certificate
                    Credentials           = ''    # flattened text for Excel
                }
                State = ''
            }

            $credentials = $sp.keyCredentials
            $count = 0

            Foreach ($credential in $credentials) {
                $count++

                # Add a structured credential object to an array (no Add-Member noise)
                $credObj = [PSCustomObject]@{
                    Index     = $count
                    Name      = $credential.displayName
                    Type      = $credential.type
                    Usage     = $credential.usage
                    ValidFrom = $credential.startDateTime
                    ValidTo   = $credential.endDateTime
                    KeyId     = $credential.keyId
                }
                $result.Prop.CredentialDetails += $credObj

                # Build flattened single-line string for Excel
                $credLine = ('{0} ({1}, {2}) {3} -> {4}' -f ($credential.displayName -as [string]), ($credential.type -as [string]), ($credential.usage -as [string]), ($credential.startDateTime -as [string]), ($credential.endDateTime -as [string]))

                if ([string]::IsNullOrEmpty($result.Prop.Credentials)) {
                    $result.Prop.Credentials = $credLine
                }
                else {
                    $result.Prop.Credentials = $result.Prop.Credentials + "`n" + $credLine
                }
            }

            $results.Add($result) | Out-Null
        }

        $finding.AffectedObjects = $results

        $results | Select-Object Name, @{n = 'Service Principal Type'; e = { $_.Prop.ServicePrincipalType } }, @{n = 'Associated Application'; e = { $_.Prop.AssociatedApplication } }, @{n = 'AppId'; e = { $_.Prop.AppId } }, @{n = 'Credentials'; e = { $_.Prop.Credentials } } | Export-Excel -Path (Join-Path $path 'Service_Principal_Certificate_Credentials.xlsx') -AutoSize -AutoFilter -TableStyle Medium16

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

Return Inspect-ServicePrincipalKeyCredentials
