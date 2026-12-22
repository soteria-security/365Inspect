$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Get-DlcGraphCollection {
    param([string]$Uri)

    $items = [System.Collections.Generic.List[Object]]::new()
    $page = Invoke-GraphRequest -Method GET -Uri $Uri
    if ($null -ne $page.value) { $items.AddRange(@($page.value)) }
    while ($null -ne $page.'@odata.nextLink') {
        $page = Invoke-GraphRequest -Method GET -Uri "$($page.'@odata.nextLink')"
        if ($null -ne $page.value) { $items.AddRange(@($page.value)) }
    }
    return $items
}

Function Get-DlcPrincipalDetail {
    param(
        [string]$PrincipalId,
        [string]$PrincipalType,
        [string]$TenantId,
        [string[]]$MicrosoftOwnerTenants
    )

    $detail = [PSCustomObject]@{
        DisplayName = ''
        AppId       = ''
        Source      = 'Unknown'
        Publisher   = 'None'
        Enabled     = ''
        Upn         = ''
    }

    $errorMark = $Error.Count
    Try {
        if ($PrincipalType -eq 'User') {
            $user = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/users/$($PrincipalId)?`$select=id,displayName,userPrincipalName"
            $detail.DisplayName = "$($user.displayName)"
            $detail.Upn = "$($user.userPrincipalName)"
            return $detail
        }

        $sp = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/servicePrincipals/$($PrincipalId)?`$select=id,appId,displayName,appOwnerOrganizationId,publisherName,verifiedPublisher,accountEnabled,servicePrincipalType"
        $detail.DisplayName = "$($sp.displayName)"
        $detail.AppId = "$($sp.appId)"
        $detail.Enabled = "$($sp.accountEnabled)"

        $owner = "$($sp.appOwnerOrganizationId)"
        $detail.Source = if ($MicrosoftOwnerTenants -contains $owner) { 'Microsoft first-party' }
        elseif ($owner -eq $TenantId) { 'Internal (registered in this tenant)' }
        elseif ($owner) { 'External (multitenant application)' }
        else { 'Unknown' }

        $verified = "$($sp.verifiedPublisher.displayName)"
        $detail.Publisher = if ($verified) { "Verified: $verified" }
        elseif ("$($sp.publisherName)") { "$($sp.publisherName)" }
        else { 'None' }
    }
    Catch {
        if ($_.Exception.Message -notmatch '404|Request_ResourceNotFound') { Throw }
        $detail.DisplayName = 'Principal not found (deleted or not readable)'
        While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
    }

    return $detail
}

Function Inspect-DeviceLocalCredentialReaders {
    Try {
        $permissionName = 'DeviceLocalCredential.Read.All'
        $graphAppId = '00000003-0000-0000-c000-000000000000'
        $microsoftOwnerTenants = @(
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
            '72f988bf-86f1-41af-91ab-2d7cd011db47',
            '9188040d-6c67-4c5b-b112-36a304b66dad'
        )

        $org = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/organization?`$select=id"
        $tenantId = "$(@($org.value)[0].id)"

        $graphSp = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/servicePrincipals(appId='$graphAppId')?`$select=id,appRoles,oauth2PermissionScopes"
        $graphSpId = "$($graphSp.id)"
        $appRole = @($graphSp.appRoles | Where-Object { "$($_.value)" -eq $permissionName })
        If ($appRole.Count -eq 0) {
            Throw "The Microsoft Graph service principal in this tenant does not publish the $permissionName application permission, so grants of it cannot be evaluated."
        }
        $appRoleId = "$($appRole[0].id)"

        $assignments = @(Get-DlcGraphCollection -Uri "https://$(@($global:graphURI))/v1.0/servicePrincipals/$graphSpId/appRoleAssignedTo" |
            Where-Object { "$($_.appRoleId)" -eq $appRoleId })

        $grants = @(Get-DlcGraphCollection -Uri "https://$(@($global:graphURI))/v1.0/oauth2PermissionGrants?`$filter=resourceId eq '$graphSpId'" |
            Where-Object { ("$($_.scope)" -split '\s+') -contains $permissionName })

        If ($assignments.Count -eq 0 -and $grants.Count -eq 0) { Return $null }

        $detailCache = @{}
        $results = [System.Collections.Generic.List[Object]]::new()

        foreach ($assignment in $assignments) {
            $principalId = "$($assignment.principalId)"
            if (-not $detailCache.ContainsKey($principalId)) {
                $detailCache[$principalId] = Get-DlcPrincipalDetail -PrincipalId $principalId -PrincipalType "$($assignment.principalType)" -TenantId $tenantId -MicrosoftOwnerTenants $microsoftOwnerTenants
            }
            $detail = $detailCache[$principalId]
            $name = if ($detail.DisplayName) { $detail.DisplayName } else { "$($assignment.principalDisplayName)" }

            $results.Add([PSCustomObject]@{
                    Name  = $name
                    Prop  = [PSCustomObject]@{
                        'Grant Type'              = 'Application permission (app-only, no signed-in user)'
                        'Principal Type'          = "$($assignment.principalType)"
                        'Service Principal ID'    = $principalId
                        'Application (Client) ID' = $detail.AppId
                        'Application Source'      = $detail.Source
                        'Publisher'               = $detail.Publisher
                        'Account Enabled'         = $detail.Enabled
                        'Granted'                 = "$($assignment.createdDateTime)"
                        'Consented For'           = 'Not applicable (application permission)'
                        'Grant ID'                = "$($assignment.id)"
                    }
                    State = ''
                })
        }

        foreach ($grant in $grants) {
            $clientId = "$($grant.clientId)"
            if (-not $detailCache.ContainsKey($clientId)) {
                $detailCache[$clientId] = Get-DlcPrincipalDetail -PrincipalId $clientId -PrincipalType 'ServicePrincipal' -TenantId $tenantId -MicrosoftOwnerTenants $microsoftOwnerTenants
            }
            $detail = $detailCache[$clientId]

            $grantType = 'Delegated permission (tenant-wide admin consent)'
            $consentedFor = 'All users'
            if ("$($grant.consentType)" -eq 'Principal') {
                $userId = "$($grant.principalId)"
                if (-not $detailCache.ContainsKey($userId)) {
                    $detailCache[$userId] = Get-DlcPrincipalDetail -PrincipalId $userId -PrincipalType 'User' -TenantId $tenantId -MicrosoftOwnerTenants $microsoftOwnerTenants
                }
                $user = $detailCache[$userId]
                $grantType = 'Delegated permission (single-user consent)'
                $consentedFor = if ($user.Upn) { $user.Upn } else { $userId }
            }

            $name = if ($detail.DisplayName) { $detail.DisplayName } else { $clientId }

            $results.Add([PSCustomObject]@{
                    Name  = $name
                    Prop  = [PSCustomObject]@{
                        'Grant Type'              = $grantType
                        'Principal Type'          = 'ServicePrincipal'
                        'Service Principal ID'    = $clientId
                        'Application (Client) ID' = $detail.AppId
                        'Application Source'      = $detail.Source
                        'Publisher'               = $detail.Publisher
                        'Account Enabled'         = $detail.Enabled
                        'Granted'                 = 'Not recorded on delegated grants'
                        'Consented For'           = $consentedFor
                        'Grant ID'                = "$($grant.id)"
                    }
                    State = ''
                })
        }

        $finding.AffectedObjects.AddRange($results)

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }
        Return $null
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

Return Inspect-DeviceLocalCredentialReaders
