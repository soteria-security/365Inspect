$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-ReadWriteAppPermissions {
    Try {
        $consents = [System.Collections.ArrayList]::new()

        $servicePrincipals = [System.Collections.ArrayList]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=servicePrincipalType eq 'Application'&`$count=true")

        $servicePrincipals.AddRange(($query).Value) | Out-Null

        if ($query.'@odata.nextlink') {
            $request = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            $servicePrincipals.AddRange($request.Value) | Out-Null
            while ($null -ne $request.'@odata.nextlink') {
                $request = (Invoke-GraphRequest -Method GET -Uri "$($request.'@odata.nextlink')")
                $servicePrincipals.AddRange($request.Value) | Out-Null
            }
        }

        $consents.AddRange([object[]]@($servicePrincipals | Where-Object { ($_.publishedPermissionScopes.Type -eq "User") -and (($_.publishedPermissionScopes.value -like "*Write*") -or ($_.publishedPermissionScopes.value -like "*fullcontrol*")) } | Select-Object @{n = 'displayName'; e = { $_.displayName } }, @{n = 'publisherName'; e = { $_.publisherName } }, @{n = 'Permission'; e = { (($_.publishedPermissionScopes | Where-Object { ($_.value -like "*write*") -or ($_.value -like "*fullcontrol*") }).value) -join ',' } }))

        $results = [System.Collections.ArrayList]::new()

        foreach ($consent in $consents) {
            $result = [PSCustomObject]@{
                Name  = $consent.displayName
                Prop  = [PSCustomObject]@{
                    Publisher   = $consent.publisherName
                    Permissions = $consent.Permission -join ','
                }
                State = ''
            }

            $results.Add($result) | Out-Null
        }

        $results | Select-Object Name, @{n = 'Publisher'; e = { $_.Prop.Publisher } }, @{n = 'Permissions'; e = { $_.Prop.Permissions } } | Export-Excel -Path (Join-Path $path 'OAuth_ReadWrite_App_Permissions.xlsx') -AutoSize -AutoFilter -TableStyle Medium16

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

Return Inspect-ReadWriteAppPermissions
