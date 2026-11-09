$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-SpoofedApplications {
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals")

        if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }

        while ($null -ne $query.'@odata.nextLink') {
            $query = Invoke-GraphRequest -Method Get -Uri $query.'@odata.nextLink'
            if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        }

        $duplicates = $servicePrincipals | Group-Object displayName | Where-Object { $_.Count -gt 1 }

        $msftTenantIds = @(
            '0d2db716-b331-4d7b-aa37-7f1ac9d35dae',
            '72f988bf-86f1-41af-91ab-2d7cd011db47'
            '73da091f-a58d-405f-9015-9bd386425255'
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
        )

        $oauthApps = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/oauth2PermissionGrants").Value

        $verifiedMicrosoftApps = $servicePrincipals | Where-Object { $_.publisherName -match "Microsoft" -and (($_.verifiedPublisher.verifiedPublisherId -eq '5206095') -or ($_.appOwnerOrganizationId -in $msftTenantIds)) }

        $dupes = $duplicates | ForEach-Object {
            [PSCustomObject]@{
                'Display Name' = $_.Name
                'Instances'    = $_.Group | Select-Object appDisplayName, id, appId, publisherName, appOwnerOrganizationId
            }
        }

        $filteredDupes = $dupes | ForEach-Object {
            $filteredInstances = $_.Instances | Where-Object { $_.appOwnerOrganizationId -notin $msftTenantIds }

            if ($filteredInstances) {
                [PSCustomObject]@{
                    'Display Name' = $_.'Display Name'
                    'Instances'    = $filteredInstances
                }
            }
        }

        $final = [System.Collections.Generic.List[Object]]::new()

        ForEach ($dupe in $filteredDupes) {
            $approvers = (($oauthApps | Where-Object { $_.clientId -eq ($dupe.Instances | Where-Object { ($_.Id -in $oauthApps.clientId) -and ($_.Id -notin $verifiedMicrosoftApps.id) }).id }) | Where-Object { $_.principalId }).principalId

            $users = [System.Collections.Generic.List[Object]]::new()

            If (-NOT [string]::IsNullOrEmpty($approvers)) {
                ForEach ($id in $approvers) {
                    $users.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$id").userPrincipalName)
                }
            }

            $dupe.Instances | Add-Member -MemberType NoteProperty -name "Approvers" -Value ($users -join ",")
            #$dupe.Instances.Approvers = ($users -join ",")

            $final.Add($dupe)
        }

        #$results = $final | Where-Object { $_.Instances | Where-Object { ($_.appDisplayName -in $verifiedMicrosoftApps.appDisplayName) -and ($_.id -notin $verifiedMicrosoftApps.id) } } | Select-Object -ExpandProperty Instances

        $final | Where-Object { ($_.'Display Name' -in $verifiedMicrosoftApps.DisplayName -or $_.Instances.appDisplayName -in $verifiedMicrosoftApps.appDisplayName ) -and ($_.id -notin $verifiedMicrosoftApps.id) } | ForEach-Object { 
            $sp = [PSCustomObject]@{
                Name                   = $_.'Display Name'
                appDisplayName         = $_.Instances.appDisplayName
                id                     = $_.Instances.id
                appId                  = $_.Instances.appId
                publisherName          = $_.Instances.publisherName
                appOwnerOrganizationId = $_.Instances.appOwnerOrganizationId
                Approvers              = $_.Instances.Approvers
            }

            $results.Add($sp)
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

Return Inspect-SpoofedApplications
