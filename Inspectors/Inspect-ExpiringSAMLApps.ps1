$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-ExpiringSAMLApps {
    Try {
        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=preferredSingleSignOnMode eq 'saml'")

        if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }

        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        }

        $expiry = (Get-Date).AddDays(30)

        $results = [System.Collections.Generic.List[Object]]::new()

        Foreach ($sp in $servicePrincipals) {
            If ($sp.keyCredentials.endDateTime -lt $expiry) {
                $prop = [ordered]@{
                    Id               = $sp.id
                    "Application Id" = $sp.appId
                }

                $counter = 0

                Foreach ($entry in $sp.keyCredentials) {
                    $counter += 1
                    $prop["Key Credential Name (Key $counter)"] = $entry.displayName
                    $prop["Key Credential Type (Key $counter)"] = $entry.type
                    $prop["Key Credential Usage (Key $counter)"] = $entry.usage
                    $prop["Expiration (Key $counter)"] = "$($entry.endDateTime) - Expiring in $(($entry.endDateTime - (Get-Date)).Days) days"
                }

                $result = [PSCustomObject]@{
                    Name  = $sp.appDisplayName
                    Prop  = $prop
                    State = ''
                }

                $results.Add($result)
            }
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

Return Inspect-ExpiringSAMLApps
