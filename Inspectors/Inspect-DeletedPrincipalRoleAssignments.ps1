$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Inspect-DeletedPrincipalRoleAssignments {
    Try {
        $graph = "https://$(@($global:graphURI))"
        $retentionDays = 30

        $controlPlaneActions = @(
            'microsoft.directory/allEntities/allProperties/allTasks',
            'microsoft.directory/roleAssignments/allProperties/allTasks',
            'microsoft.directory/roleDefinitions/allProperties/allTasks',
            'microsoft.directory/applications/credentials/update',
            'microsoft.directory/servicePrincipals/credentials/update'
        )

        $controlPlaneRoleNames = @(
            'Global Administrator',
            'Privileged Role Administrator',
            'Privileged Authentication Administrator',
            'Partner Tier2 Support'
        )

        $tierRank = @{ 'ControlPlane' = 4; 'Privileged' = 3; 'Unclassified' = 2; 'Standard' = 1 }
        $tierLabel = @{ 'ControlPlane' = 'control plane'; 'Privileged' = 'privileged'; 'Unclassified' = 'privilege unclassified, treated as privileged'; 'Standard' = 'not privileged' }

        function Invoke-PagedGraph ($uri) {
            $items = [System.Collections.Generic.List[Object]]::new()
            Try {
                $response = Invoke-GraphRequest -Method GET -Uri $uri
            }
            Catch {
                If ($_.Exception.Message -match "(429)") {
                    Start-Sleep -Seconds 5
                    $response = Invoke-GraphRequest -Method GET -Uri $uri
                }
                Else {
                    Throw
                }
            }
            if ($null -ne $response.Value) { $items.AddRange(@($response.Value)) }
            while ($null -ne $response.'@odata.nextlink') {
                $next = "$($response.'@odata.nextlink')"
                Try {
                    $response = Invoke-GraphRequest -Method GET -Uri $next
                }
                Catch {
                    If ($_.Exception.Message -match "(429)") {
                        Start-Sleep -Seconds 5
                        $response = Invoke-GraphRequest -Method GET -Uri $next
                    }
                    Else {
                        Throw
                    }
                }
                if ($null -ne $response.Value) { $items.AddRange(@($response.Value)) }
            }
            return $items
        }

        function Get-OptionalObject ($uri) {
            $errorMark = $Error.Count
            Try {
                return (Invoke-GraphRequest -Method GET -Uri $uri)
            }
            Catch {
                If ("$($_.ToString()) $($_.Exception.Message)" -notmatch 'Request_ResourceNotFound|ResourceNotFound|NotFound|\b404\b') { Throw }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                return $null
            }
        }

        function Get-DeletedPrincipal ($id) {
            $deleted = Get-OptionalObject "$graph/v1.0/directory/deletedItems/$id"
            if ($null -eq $deleted) { return $null }
            if (-not [string]::IsNullOrWhiteSpace("$($deleted.deletedDateTime)") -and "$($deleted.'@odata.type')" -ne '#microsoft.graph.user') { return $deleted }

            $type = "$($deleted.'@odata.type')"
            $select = switch ($type) {
                '#microsoft.graph.user' { 'id,displayName,userPrincipalName,accountEnabled,onPremisesSyncEnabled,deletedDateTime' }
                '#microsoft.graph.group' { 'id,displayName,isAssignableToRole,onPremisesSyncEnabled,deletedDateTime' }
                '#microsoft.graph.servicePrincipal' { 'id,displayName,appId,accountEnabled,deletedDateTime' }
                '#microsoft.graph.application' { 'id,displayName,appId,deletedDateTime' }
                default { 'id,displayName,deletedDateTime' }
            }
            $probe = Get-OptionalObject "$graph/v1.0/directory/deletedItems/$($id)?`$select=$select"
            if ($null -eq $probe) { return $deleted }
            return [PSCustomObject]@{
                '@odata.type'         = $type
                id                    = "$($probe.id)"
                displayName           = "$($probe.displayName)"
                userPrincipalName     = "$($probe.userPrincipalName)"
                appId                 = "$($probe.appId)"
                accountEnabled        = $probe.accountEnabled
                onPremisesSyncEnabled = $probe.onPremisesSyncEnabled
                isAssignableToRole    = $probe.isAssignableToRole
                deletedDateTime       = $probe.deletedDateTime
            }
        }

        function ConvertTo-UtcDate ($value) {
            if ($null -eq $value -or "$value" -eq '') { return $null }
            if ($value -is [datetime]) { return $value.ToUniversalTime() }
            return [datetime]::Parse("$value", [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
        }

        $coverage = [System.Collections.Generic.List[string]]::new()

        $definitions = @{}
        foreach ($role in (Invoke-PagedGraph "$graph/beta/roleManagement/directory/roleDefinitions")) {
            $actions = [System.Collections.Generic.List[string]]::new()
            foreach ($permission in @($role.rolePermissions)) {
                foreach ($action in @($permission.allowedResourceActions)) {
                    if ($null -ne $action) { $actions.Add("$action") }
                }
            }

            $isControlPlane = $controlPlaneRoleNames -contains "$($role.displayName)"
            foreach ($action in $controlPlaneActions) {
                if ($actions.Contains($action)) { $isControlPlane = $true }
            }

            $tier = 'Standard'
            $source = 'Microsoft'
            if ($role.isPrivileged -eq $true) {
                $tier = 'Privileged'
            }
            elseif ($null -eq $role.isPrivileged) {
                $source = 'Derived'
                $tier = 'Unclassified'
                foreach ($action in $actions) {
                    if ($action -like 'microsoft.directory/*credentials/update' -or
                        $action -like 'microsoft.directory/*allProperties/allTasks' -or
                        $action -eq 'microsoft.directory/users/password/update' -or
                        $action -like 'microsoft.directory/*authenticationMethods/*') {
                        $tier = 'Privileged'
                    }
                }
            }
            if ($isControlPlane) { $tier = 'ControlPlane' }

            $definitions["$($role.id)"] = [PSCustomObject]@{
                Name    = "$($role.displayName)"
                BuiltIn = ($role.isBuiltIn -eq $true)
                Tier    = $tier
                Source  = $source
            }
        }

        $assignments = [System.Collections.Generic.List[Object]]::new()
        foreach ($assignment in (Invoke-PagedGraph "$graph/beta/roleManagement/directory/roleAssignments")) {
            $assignments.Add([PSCustomObject]@{
                    Id               = "$($assignment.id)"
                    PrincipalId      = "$($assignment.principalId)"
                    RoleDefinitionId = "$($assignment.roleDefinitionId)"
                    Scope            = "$($assignment.directoryScopeId)"
                    AppScope         = "$($assignment.appScopeId)"
                    Type             = 'Active'
                })
        }

        $eligibilityRead = $false
        If (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalogCached)) {
            $errorMark = $Error.Count
            Try {
                foreach ($schedule in (Invoke-PagedGraph "$graph/beta/roleManagement/directory/roleEligibilitySchedules")) {
                    $assignments.Add([PSCustomObject]@{
                            Id               = "$($schedule.id)"
                            PrincipalId      = "$($schedule.principalId)"
                            RoleDefinitionId = "$($schedule.roleDefinitionId)"
                            Scope            = "$($schedule.directoryScopeId)"
                            AppScope         = "$($schedule.appScopeId)"
                            Type             = 'PIM eligible'
                        })
                }
                $eligibilityRead = $true
            }
            Catch {
                If (-not (Test-LicenseBlockedError -ErrorRecord $_)) { Throw }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }
        If (-not $eligibilityRead) {
            $coverage.Add('PIM eligible assignments were not evaluated because the tenant is not licensed for Privileged Identity Management; only active assignments were checked.')
        }

        $principalIds = @($assignments | ForEach-Object { $_.PrincipalId } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
        If ($principalIds.Count -eq 0) { Return $null }

        $live = @{}
        for ($start = 0; $start -lt $principalIds.Count; $start += 1000) {
            $end = [System.Math]::Min([int]($start + 999), [int]($principalIds.Count - 1))
            $body = ConvertTo-Json -InputObject @{ ids = @($principalIds[$start..$end]) } -Depth 3 -Compress
            $response = Invoke-GraphRequest -Method POST -Uri "$graph/v1.0/directoryObjects/getByIds" -Body $body -ContentType 'application/json'
            foreach ($object in @($response.value)) {
                if ($null -eq $object) { continue }
                if ([string]::IsNullOrWhiteSpace("$($object.deletedDateTime)")) { $live["$($object.id)"] = $true }
            }
        }

        $unresolved = [System.Collections.Generic.List[Object]]::new()
        foreach ($principalId in $principalIds) {
            if ($live.ContainsKey($principalId)) { continue }
            $deleted = Get-DeletedPrincipal $principalId
            if ($null -ne $deleted) {
                $unresolved.Add([PSCustomObject]@{ Id = $principalId; Restorable = $true; Object = $deleted })
                continue
            }
            $current = Get-OptionalObject "$graph/v1.0/directoryObjects/$principalId"
            if ($null -ne $current) { continue }
            $unresolved.Add([PSCustomObject]@{ Id = $principalId; Restorable = $false; Object = $null })
        }

        If ($unresolved.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $assignmentCount = 0
        $restorableCount = 0
        $restorableControlPlane = 0
        $worstRestorable = 0
        $derivedRoles = @{}
        $unclassifiedRoles = @{}

        foreach ($entry in $unresolved) {
            $held = @($assignments | Where-Object { $_.PrincipalId -eq $entry.Id })
            $assignmentCount = $assignmentCount + $held.Count

            $highest = 0
            $roleLines = [System.Collections.Generic.List[string]]::new()
            foreach ($assignment in $held) {
                $definition = $definitions[$assignment.RoleDefinitionId]
                if ($null -ne $definition) {
                    $roleName = $definition.Name
                    $kind = if ($definition.BuiltIn) { 'built-in' } else { 'custom' }
                    $tier = $definition.Tier
                    if ($definition.Source -eq 'Derived' -and $definition.Tier -ne 'Unclassified') { $derivedRoles[$roleName] = $true }
                }
                else {
                    $roleName = "Unknown role $($assignment.RoleDefinitionId)"
                    $kind = 'unknown'
                    $tier = 'Unclassified'
                }
                if ($tier -eq 'Unclassified') { $unclassifiedRoles[$roleName] = $true }
                $appScoped = -not ([string]::IsNullOrWhiteSpace($assignment.AppScope) -or $assignment.AppScope -eq '/')
                $tenantWide = ([string]::IsNullOrWhiteSpace($assignment.Scope) -or $assignment.Scope -eq '/') -and -not $appScoped
                if ($tier -eq 'ControlPlane' -and -not $tenantWide) { $tier = 'Privileged' }
                if ($tierRank[$tier] -gt $highest) { $highest = $tierRank[$tier] }

                $scopeText = if ($tenantWide) { 'tenant scope' } elseif ($appScoped) { "application scope $($assignment.AppScope)" } else { "directory scope $($assignment.Scope)" }
                $idText = if ($assignment.Type -eq 'Active') { "assignment $($assignment.Id)" } else { "role definition $($assignment.RoleDefinitionId)" }
                $roleLines.Add("$roleName ($kind, $($tierLabel[$tier]), $($assignment.Type), $scopeText, $idText)")
            }

            $highestTier = 'Standard'
            foreach ($candidate in @('ControlPlane', 'Privileged', 'Unclassified', 'Standard')) {
                if ($tierRank[$candidate] -eq $highest) { $highestTier = $candidate }
            }

            $prop = [ordered]@{ 'Principal ID' = $entry.Id }

            if ($entry.Restorable) {
                $restorableCount = $restorableCount + 1
                if ($highest -gt $worstRestorable) { $worstRestorable = $highest }
                if ($highestTier -eq 'ControlPlane') { $restorableControlPlane = $restorableControlPlane + 1 }

                $object = $entry.Object
                $type = "$($object.'@odata.type')" -replace '^#microsoft\.graph\.', ''
                if ([string]::IsNullOrWhiteSpace($type)) { $type = 'unknown' }
                $displayName = "$($object.displayName)"
                $name = if (-not [string]::IsNullOrWhiteSpace($displayName)) { $displayName } else { "Deleted principal $($entry.Id)" }

                $prop['Principal Type'] = $type
                if (-not [string]::IsNullOrWhiteSpace("$($object.userPrincipalName)")) { $prop['User Principal Name'] = "$($object.userPrincipalName)" }
                if (-not [string]::IsNullOrWhiteSpace("$($object.appId)")) { $prop['Application ID'] = "$($object.appId)" }
                $prop['Deletion State'] = 'Soft-deleted; restorable'
                $deletedAt = ConvertTo-UtcDate $object.deletedDateTime
                if ($null -ne $deletedAt) {
                    $prop['Deleted (UTC)'] = $deletedAt.ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)
                    $prop['Restorable Until (UTC)'] = $deletedAt.AddDays($retentionDays).ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)
                }
                else {
                    $prop['Deleted (UTC)'] = 'Not returned by Microsoft Graph'
                }
                if ($null -ne $object.accountEnabled) { $prop['Account Enabled At Deletion'] = "$($object.accountEnabled)" }
                if ($object.onPremisesSyncEnabled -eq $true) { $prop['Synchronized From On-Premises'] = 'True' }
                if ($object.isAssignableToRole -eq $true) { $prop['Role-Assignable Group'] = 'True' }
                $prop['Roles'] = ($roleLines -join '; ')
                $prop['Highest Role Tier'] = $tierLabel[$highestTier]
                $prop['Recommendation'] = 'Confirm the deletion was intended. If the principal should stay deleted, remove these role assignments so a restore cannot reinstate them, then permanently delete the object if no recovery is needed. If it was deleted in error, restore it and review each role before it is used.'
                $sortKey = 10 + $highest
            }
            else {
                $name = "Unresolved principal $($entry.Id)"
                $prop['Principal Type'] = 'unknown'
                $prop['Deletion State'] = 'Not found in the directory or in deleted items; consistent with permanent deletion'
                $prop['Roles'] = ($roleLines -join '; ')
                $prop['Highest Role Tier'] = $tierLabel[$highestTier]
                $prop['Recommendation'] = 'Remove these role assignments. The principal cannot be restored, so the assignments only misstate who holds each role.'
                $sortKey = $highest
            }

            $rows.Add([PSCustomObject]@{
                    SortKey = $sortKey
                    Row     = [PSCustomObject]@{
                        Name  = $name
                        Prop  = [PSCustomObject]$prop
                        State = ''
                    }
                })
        }

        foreach ($item in @($rows | Sort-Object -Property @{ Expression = 'SortKey'; Descending = $true }, @{ Expression = { $_.Row.Name }; Descending = $false })) {
            $finding.AffectedObjects.Add($item.Row) | Out-Null
        }

        if ($derivedRoles.Count -gt 0) {
            $coverage.Add("Microsoft returned no privilege classification for these roles, so their directory permissions were used to classify them: $(@($derivedRoles.Keys | Sort-Object) -join ', ').")
        }
        if ($unclassifiedRoles.Count -gt 0) {
            $coverage.Add("These roles could not be classified and were treated as privileged: $(@($unclassifiedRoles.Keys | Sort-Object) -join ', ').")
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

return Inspect-DeletedPrincipalRoleAssignments
