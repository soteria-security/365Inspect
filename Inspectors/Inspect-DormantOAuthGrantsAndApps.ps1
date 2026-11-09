$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DormantOAuthGrantsAndApps {
    Try {
        $staleDays = 90
        $abandonedDays = 180
        $neverUsedGraceDays = 30

        # Sensitive scopes that elevate Risk Rating when held by Never-Used / Abandoned SPs.
        $sensitiveScopes = @(
            'Mail.', 'Files.', 'Directory.', 'Sites.', 'User.', 'Group.', 'Calendars.',
            'Contacts.', 'Chat.', 'ChannelMessage.', 'AuditLog.', 'Policy.',
            'RoleManagement.', 'Application.', 'AppRoleAssignment.', 'EWS.', 'offline_access'
        )

        $microsoftOwnerTenants = @(
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
            '72f988bf-86f1-41af-91ab-2d7cd011db47',
            '9188040d-6c67-4c5b-b112-36a304b66dad'
        )

        # 1. Page through application-type service principals, requesting signInActivity
        #    and createdDateTime in a single call.
        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()
        $spUri = "https://$($global:graphURI)/beta/servicePrincipals?`$filter=servicePrincipalType eq 'Application'&`$select=id,appId,displayName,publisherName,appOwnerOrganizationId,signInActivity,createdDateTime&`$top=999"
        Try {
            $spQuery = (Invoke-GraphRequest -Method GET -Uri $spUri)
        }
        Catch {
            If ($_.Exception.Message -match "(429)") {
                Start-Sleep -Seconds 5
                $spQuery = (Invoke-GraphRequest -Method GET -Uri $spUri)
            }
            Else {
                Throw
            }
        }
        if ($null -ne $spQuery.Value) { $servicePrincipals.AddRange($spQuery.Value) }
        while ($null -ne $spQuery.'@odata.nextlink') {
            Try {
                $spQuery = (Invoke-GraphRequest -Method GET -Uri "$($spQuery.'@odata.nextlink')")
            }
            Catch {
                If ($_.Exception.Message -match "(429)") {
                    Start-Sleep -Seconds 5
                    $spQuery = (Invoke-GraphRequest -Method GET -Uri "$($spQuery.'@odata.nextlink')")
                }
                Else {
                    Throw
                }
            }
            if ($null -ne $spQuery.Value) { $servicePrincipals.AddRange($spQuery.Value) }
        }

        # 2. Page through delegated grants and group by clientId.
        $grants = [System.Collections.Generic.List[Object]]::new()
        Try {
            $grantQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/oauth2PermissionGrants")
        }
        Catch {
            If ($_.Exception.Message -match "(429)") {
                Start-Sleep -Seconds 5
                $grantQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/oauth2PermissionGrants")
            }
            Else {
                Throw
            }
        }
        if ($null -ne $grantQuery.Value) { $grants.AddRange($grantQuery.Value) }
        while ($null -ne $grantQuery.'@odata.nextlink') {
            Try {
                $grantQuery = (Invoke-GraphRequest -Method GET -Uri "$($grantQuery.'@odata.nextlink')")
            }
            Catch {
                If ($_.Exception.Message -match "(429)") {
                    Start-Sleep -Seconds 5
                    $grantQuery = (Invoke-GraphRequest -Method GET -Uri "$($grantQuery.'@odata.nextlink')")
                }
                Else {
                    Throw
                }
            }
            if ($null -ne $grantQuery.Value) { $grants.AddRange($grantQuery.Value) }
        }

        $grantsByClient = @{}
        foreach ($g in $grants) {
            if (-not $grantsByClient.ContainsKey($g.clientId)) {
                $grantsByClient[$g.clientId] = [System.Collections.Generic.List[String]]::new()
            }
            if (-not [string]::IsNullOrEmpty($g.scope)) {
                foreach ($scope in ($g.scope -split '\s+')) {
                    if (-not [string]::IsNullOrWhiteSpace($scope)) {
                        $grantsByClient[$g.clientId].Add($scope) | Out-Null
                    }
                }
            }
        }

        $now = Get-Date
        $rows = [System.Collections.Generic.List[Object]]::new()
        $sensitiveSeen = $false

        foreach ($sp in $servicePrincipals) {
            if ($microsoftOwnerTenants -contains $sp.appOwnerOrganizationId) { continue }

            $hasDelegatedGrants = $grantsByClient.ContainsKey($sp.id) -and $grantsByClient[$sp.id].Count -gt 0

            # Inspector scope: SPs that hold delegated grants. App-only grants are
            # covered by the granted-appRole inspector; correlating those here would
            # double-count without adding signal.
            if (-not $hasDelegatedGrants) { continue }

            $delegatedLast = $sp.signInActivity.delegatedClientSignInActivity.lastSignInDateTime
            $appLast = $sp.signInActivity.applicationAuthenticationClientSignInActivity.lastSignInDateTime

            $delegatedLastDate = if (-not [string]::IsNullOrEmpty($delegatedLast)) { [DateTime]::Parse($delegatedLast) } else { $null }
            $appLastDate = if (-not [string]::IsNullOrEmpty($appLast)) { [DateTime]::Parse($appLast) } else { $null }

            $lastUseDate = $null
            if ($null -ne $delegatedLastDate -and $null -ne $appLastDate) {
                $lastUseDate = if ($delegatedLastDate -gt $appLastDate) { $delegatedLastDate } else { $appLastDate }
            }
            elseif ($null -ne $delegatedLastDate) {
                $lastUseDate = $delegatedLastDate
            }
            elseif ($null -ne $appLastDate) {
                $lastUseDate = $appLastDate
            }

            $createdDate = if (-not [string]::IsNullOrEmpty($sp.createdDateTime)) { [DateTime]::Parse($sp.createdDateTime) } else { $null }

            $status = $null
            $daysSinceLastUse = $null

            if ($null -eq $lastUseDate) {
                # Never used. Skip if too new to flag.
                if ($null -eq $createdDate -or ($now - $createdDate).TotalDays -lt $neverUsedGraceDays) {
                    continue
                }
                $status = 'Never Used'
            }
            else {
                $daysSinceLastUse = [Math]::Round(($now - $lastUseDate).TotalDays, 0)
                if ($daysSinceLastUse -ge $abandonedDays) {
                    $status = 'Abandoned'
                }
                elseif ($daysSinceLastUse -ge $staleDays) {
                    $status = 'Stale'
                }
                else {
                    continue
                }
            }

            # Detect whether this SP holds any sensitive-scope grants.
            $scopes = $grantsByClient[$sp.id] | Sort-Object -Unique
            $isSensitive = $false
            foreach ($scope in $scopes) {
                foreach ($prefix in $sensitiveScopes) {
                    if ($scope -like "$prefix*") { $isSensitive = $true; break }
                }
                if ($isSensitive) { break }
            }

            if ($isSensitive -and ($status -eq 'Never Used' -or $status -eq 'Abandoned')) {
                $sensitiveSeen = $true
            }

            $rows.Add([PSCustomObject]@{
                    Name  = $sp.displayName
                    Prop  = [PSCustomObject]@{
                        'AppId'                 = $sp.appId
                        'Publisher'             = if ([string]::IsNullOrEmpty($sp.publisherName)) { 'None' } else { $sp.publisherName }
                        'CreatedDate'           = if ($null -ne $createdDate) { $createdDate.ToString('yyyy-MM-dd') } else { 'Unknown' }
                        'LastDelegatedSignIn'   = if ($null -ne $delegatedLastDate) { $delegatedLastDate.ToString('yyyy-MM-dd') } else { 'Never' }
                        'LastAppOnlySignIn'     = if ($null -ne $appLastDate) { $appLastDate.ToString('yyyy-MM-dd') } else { 'Never' }
                        'DaysSinceLastUse'      = if ($null -ne $daysSinceLastUse) { $daysSinceLastUse } else { 'N/A' }
                        'ActiveDelegatedScopes' = if ($scopes.Count -gt 0) { ($scopes -join ', ') } else { 'None' }
                        'Status'                = $status
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-DormantOAuthGrantsAndApps
