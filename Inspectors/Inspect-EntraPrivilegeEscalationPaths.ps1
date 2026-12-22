$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-EntraPrivilegeEscalationPaths {
    Try {
        $graphAppId = '00000003-0000-0000-c000-000000000000'
        $maxPathsListedPerSink = 10
        $principalSelect = "id,displayName,userPrincipalName,userType,accountEnabled,appId"

        $microsoftOwnerTenants = @(
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
            '72f988bf-86f1-41af-91ab-2d7cd011db47',
            '9188040d-6c67-4c5b-b112-36a304b66dad'
        )

        $tier0GraphPermissions = @(
            'RoleManagement.ReadWrite.Directory',
            'AppRoleAssignment.ReadWrite.All',
            'Application.ReadWrite.All',
            'Directory.ReadWrite.All'
        )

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
            if ($null -ne $response.Value) { $items.AddRange($response.Value) }
            while ($null -ne $response.'@odata.nextlink') {
                Try {
                    $response = Invoke-GraphRequest -Method GET -Uri "$($response.'@odata.nextlink')"
                }
                Catch {
                    If ($_.Exception.Message -match "(429)") {
                        Start-Sleep -Seconds 5
                        $response = Invoke-GraphRequest -Method GET -Uri "$($response.'@odata.nextlink')"
                    }
                    Else {
                        Throw
                    }
                }
                if ($null -ne $response.Value) { $items.AddRange($response.Value) }
            }
            return $items
        }

        function Invoke-GraphBatchGet ($relativeUris) {
            $results = @{}
            $unique = @(@($relativeUris) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
            if ($unique.Count -eq 0) { return $results }

            $batchUri = "https://$(@($global:graphURI))/beta/`$batch"
            $index = 0
            while ($index -lt $unique.Count) {
                $take = [System.Math]::Min([int]20, [int]($unique.Count - $index))
                $chunk = @($unique[$index..($index + $take - 1)])
                $index = $index + $take

                $requests = [System.Collections.Generic.List[Object]]::new()
                for ($i = 0; $i -lt $chunk.Count; $i++) {
                    $requests.Add([PSCustomObject]@{ id = "$i"; method = 'GET'; url = $chunk[$i] })
                }
                $body = [PSCustomObject]@{ requests = $requests.ToArray() } | ConvertTo-Json -Depth 6 -Compress

                $batchSucceeded = $false
                $errorMark = $Error.Count
                Try {
                    $response = Invoke-GraphRequest -Method POST -Uri $batchUri -Body $body -ContentType 'application/json'
                    foreach ($item in @($response.responses)) {
                        $status = [int]$item.status
                        $slot = [int]$item.id
                        if ($status -ge 200 -and $status -lt 300) { $results[$chunk[$slot]] = $item.body }
                        else { $results[$chunk[$slot]] = $null }
                    }
                    $batchSucceeded = $true
                }
                Catch {
                    $batchSucceeded = $false
                    While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                }

                if (-not $batchSucceeded) {
                    foreach ($relative in $chunk) {
                        $errorMark2 = $Error.Count
                        Try {
                            $results[$relative] = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta$relative"
                        }
                        Catch {
                            $results[$relative] = $null
                            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                        }
                    }
                }
            }
            return $results
        }

        function Get-BatchCollection ($batchResults, $relativeUri) {
            if ([string]::IsNullOrWhiteSpace($relativeUri)) { return @() }
            if (-not $batchResults.ContainsKey($relativeUri)) { return @() }
            $body = $batchResults[$relativeUri]
            if ($null -eq $body) { return @() }
            if ($null -eq $body.value) { return @() }
            return @(@($body.value) | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace("$($_.id)") })
        }

        function Get-PrincipalKind ($principal) {
            $type = "$($principal.'@odata.type')"
            if ($type -eq '#microsoft.graph.user') { return 'User' }
            if ($type -eq '#microsoft.graph.group') { return 'Group' }
            if ($type -eq '#microsoft.graph.servicePrincipal') { return 'ServicePrincipal' }
            if (-not [string]::IsNullOrWhiteSpace("$($principal.userPrincipalName)")) { return 'User' }
            if (-not [string]::IsNullOrWhiteSpace("$($principal.appId)")) { return 'ServicePrincipal' }
            return 'Unknown'
        }

        function Format-Principal ($principal) {
            if (-not [string]::IsNullOrWhiteSpace("$($principal.userPrincipalName)")) { return "$($principal.userPrincipalName)" }
            if (-not [string]::IsNullOrWhiteSpace("$($principal.displayName)")) { return "$($principal.displayName)" }
            return "$($principal.id)"
        }

        function Test-EntryCandidate ($principal, $blockedPrincipals) {
            if ($null -eq $principal) { return $false }
            if ([string]::IsNullOrWhiteSpace("$($principal.id)")) { return $false }
            if ($blockedPrincipals.ContainsKey("$($principal.id)")) { return $false }
            if ($principal.accountEnabled -eq $false) { return $false }
            return $true
        }

        function New-PathRecord ($sinkKey, $sinkName, $sinkType, $sinkDetail, $isControlPlane, $entry, $hops, $assignment, $viaId, $viaLabel, $viaKind, $viaRelation) {
            return [PSCustomObject]@{
                SinkKey        = $sinkKey
                SinkName       = $sinkName
                SinkType       = $sinkType
                SinkDetail     = $sinkDetail
                IsControlPlane = $isControlPlane
                EntryId        = "$($entry.id)"
                EntryLabel     = (Format-Principal $entry)
                EntryKind      = (Get-PrincipalKind $entry)
                EntryGuest     = ("$($entry.userType)" -eq 'Guest')
                Hops           = $hops
                Assignment     = $assignment
                ViaId          = $viaId
                ViaLabel       = $viaLabel
                ViaKind        = $viaKind
                ViaRelation    = $viaRelation
            }
        }

        $tenantId = "$((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization").value.id)"

        $roleDefinitions = Invoke-PagedGraph "https://$(@($global:graphURI))/beta/roleManagement/directory/roleDefinitions"

        $isPrivilegedAvailable = $false
        foreach ($role in $roleDefinitions) {
            if ($null -ne $role.isPrivileged) { $isPrivilegedAvailable = $true }
        }

        $privilegedRoles = @{}
        $controlPlaneRoleIds = @{}
        foreach ($role in $roleDefinitions) {
            $actions = @()
            foreach ($permission in @($role.rolePermissions)) {
                if ($null -ne $permission.allowedResourceActions) { $actions = $actions + @($permission.allowedResourceActions) }
            }

            $isControlPlane = $false
            foreach ($action in $controlPlaneActions) {
                if ($actions -contains $action) { $isControlPlane = $true }
            }
            if ($controlPlaneRoleNames -contains "$($role.displayName)") { $isControlPlane = $true }

            $isPrivileged = $false
            if ($isPrivilegedAvailable) {
                if ($role.isPrivileged -eq $true) { $isPrivileged = $true }
            }
            else {
                foreach ($action in $actions) {
                    if ($action -like 'microsoft.directory/*credentials/update' -or
                        $action -like 'microsoft.directory/*allProperties/allTasks' -or
                        $action -eq 'microsoft.directory/users/password/update' -or
                        $action -like 'microsoft.directory/*authenticationMethods/*') {
                        $isPrivileged = $true
                    }
                }
            }
            if ($isControlPlane) { $isPrivileged = $true }

            if ($isPrivileged) {
                $privilegedRoles["$($role.id)"] = $role
                if ($isControlPlane) { $controlPlaneRoleIds["$($role.id)"] = $true }
            }
        }

        $roleAssignments = Invoke-PagedGraph "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignments"

        $eligibleAssignments = @()
        $errorMark3 = $Error.Count
        Try {
            $eligibleAssignments = Invoke-PagedGraph "https://$(@($global:graphURI))/beta/roleManagement/directory/roleEligibilityScheduleInstances"
        }
        Catch {
            $eligibleAssignments = @()
            While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
        }
        $pimCoverage = ($eligibleAssignments.Count -gt 0)

        $scopedOutCount = 0
        $roleHolders = @{}
        $controlPlaneHolders = @{}

        foreach ($assignment in $roleAssignments) {
            $roleKey = "$($assignment.roleDefinitionId)"
            if (-not $privilegedRoles.ContainsKey($roleKey)) { continue }
            if ("$($assignment.directoryScopeId)" -ne '/') { $scopedOutCount = $scopedOutCount + 1; continue }
            if (-not $roleHolders.ContainsKey($roleKey)) { $roleHolders[$roleKey] = [System.Collections.Generic.List[Object]]::new() }
            $roleHolders[$roleKey].Add([PSCustomObject]@{ PrincipalId = "$($assignment.principalId)"; Assignment = 'Standing' })
            if ($controlPlaneRoleIds.ContainsKey($roleKey)) { $controlPlaneHolders["$($assignment.principalId)"] = $true }
        }

        foreach ($assignment in $eligibleAssignments) {
            $roleKey = "$($assignment.roleDefinitionId)"
            if (-not $privilegedRoles.ContainsKey($roleKey)) { continue }
            if ("$($assignment.directoryScopeId)" -ne '/') { $scopedOutCount = $scopedOutCount + 1; continue }
            if (-not $roleHolders.ContainsKey($roleKey)) { $roleHolders[$roleKey] = [System.Collections.Generic.List[Object]]::new() }
            $roleHolders[$roleKey].Add([PSCustomObject]@{ PrincipalId = "$($assignment.principalId)"; Assignment = 'PIM Eligible' })
        }

        $graphSp = @((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=appId eq '$graphAppId'").value)[0]
        $graphSpId = "$($graphSp.id)"

        $tier0AppRoleIds = @{}
        foreach ($appRole in @($graphSp.appRoles)) {
            if ($tier0GraphPermissions -contains "$($appRole.value)") { $tier0AppRoleIds["$($appRole.id)"] = "$($appRole.value)" }
        }

        $graphGrants = Invoke-PagedGraph "https://$(@($global:graphURI))/beta/servicePrincipals/$graphSpId/appRoleAssignedTo"

        $tier0Principals = @{}
        foreach ($grant in $graphGrants) {
            $appRoleKey = "$($grant.appRoleId)"
            if (-not $tier0AppRoleIds.ContainsKey($appRoleKey)) { continue }
            if ("$($grant.principalType)" -ne 'ServicePrincipal') { continue }
            $principalId = "$($grant.principalId)"
            if (-not $tier0Principals.ContainsKey($principalId)) {
                $tier0Principals[$principalId] = [System.Collections.Generic.List[String]]::new()
            }
            if ($tier0Principals[$principalId] -notcontains $tier0AppRoleIds[$appRoleKey]) {
                $tier0Principals[$principalId].Add($tier0AppRoleIds[$appRoleKey])
            }
        }

        $restrictedAuMembers = @{}
        $errorMark4 = $Error.Count
        Try {
            foreach ($au in (Invoke-PagedGraph "https://$(@($global:graphURI))/beta/administrativeUnits?`$filter=isMemberManagementRestricted eq true")) {
                foreach ($member in (Invoke-PagedGraph "https://$(@($global:graphURI))/beta/administrativeUnits/$($au.id)/members?`$select=id")) {
                    $restrictedAuMembers["$($member.id)"] = "$($au.displayName)"
                }
            }
        }
        Catch {
            $restrictedAuMembers = @{}
            While ($Error.Count -gt $errorMark4) { $Error.RemoveAt(0) }
        }

        $credentialPolicyNote = 'None'
        $errorMark5 = $Error.Count
        Try {
            $defaultPolicy = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/defaultAppManagementPolicy"
            if ($defaultPolicy.isEnabled -eq $true) {
                $restricted = [System.Collections.Generic.List[String]]::new()
                foreach ($restriction in @($defaultPolicy.applicationRestrictions.passwordCredentials)) {
                    if ("$($restriction.restrictionType)" -eq 'passwordAddition' -and "$($restriction.state)" -eq 'enabled') { $restricted.Add('application password addition') }
                }
                foreach ($restriction in @($defaultPolicy.servicePrincipalRestrictions.passwordCredentials)) {
                    if ("$($restriction.restrictionType)" -eq 'passwordAddition' -and "$($restriction.state)" -eq 'enabled') { $restricted.Add('service principal password addition') }
                }
                if ($restricted.Count -gt 0) {
                    $credentialPolicyNote = "Tenant default app management policy restricts $($restricted -join ' and '), which mitigates but does not sever ownership paths because certificate credentials remain permitted"
                }
                else {
                    $credentialPolicyNote = 'Tenant default app management policy is enabled but does not restrict password addition'
                }
            }
        }
        Catch {
            $credentialPolicyNote = 'None'
            While ($Error.Count -gt $errorMark5) { $Error.RemoveAt(0) }
        }

        $tier0SpUri = @{}
        $tier0SpOwnersUri = @{}
        $holderObjectUri = @{}

        foreach ($principalId in @($tier0Principals.Keys)) {
            $tier0SpUri[$principalId] = "/servicePrincipals/$principalId"
            $tier0SpOwnersUri[$principalId] = "/servicePrincipals/$principalId/owners?`$select=$principalSelect"
        }
        foreach ($roleKey in @($roleHolders.Keys)) {
            foreach ($holder in $roleHolders[$roleKey]) {
                $holderObjectUri["$($holder.PrincipalId)"] = "/directoryObjects/$($holder.PrincipalId)"
            }
        }

        $pass1Uris = @($tier0SpUri.Values) + @($tier0SpOwnersUri.Values) + @($holderObjectUri.Values)
        $pass1 = Invoke-GraphBatchGet $pass1Uris

        $holderObjects = @{}
        foreach ($principalId in @($holderObjectUri.Keys)) {
            $object = $pass1[$holderObjectUri[$principalId]]
            if ($null -ne $object) { $holderObjects[$principalId] = $object }
        }

        $groupMembersUri = @{}
        $groupOwnersUri = @{}
        $holderSpOwnersUri = @{}
        foreach ($principalId in @($holderObjects.Keys)) {
            $kind = Get-PrincipalKind $holderObjects[$principalId]
            if ($kind -eq 'Group') {
                $groupMembersUri[$principalId] = "/groups/$principalId/transitiveMembers?`$select=$principalSelect"
                $groupOwnersUri[$principalId] = "/groups/$principalId/owners?`$select=$principalSelect"
            }
            elseif ($kind -eq 'ServicePrincipal') {
                $holderSpOwnersUri[$principalId] = "/servicePrincipals/$principalId/owners?`$select=$principalSelect"
            }
        }

        $tier0Sp = @{}
        foreach ($principalId in @($tier0Principals.Keys)) {
            $sp = $pass1[$tier0SpUri[$principalId]]
            if ($null -eq $sp) { continue }
            if ($microsoftOwnerTenants -contains "$($sp.appOwnerOrganizationId)") { continue }
            $tier0Sp[$principalId] = $sp
        }

        $appQueryUri = @{}
        foreach ($principalId in @($tier0Sp.Keys)) {
            $appQueryUri[$principalId] = "/applications?`$filter=appId eq '$($tier0Sp[$principalId].appId)'&`$select=id,displayName,appId"
        }

        $pass2Uris = @($groupMembersUri.Values) + @($groupOwnersUri.Values) + @($holderSpOwnersUri.Values) + @($appQueryUri.Values)
        $pass2 = Invoke-GraphBatchGet $pass2Uris

        $appObject = @{}
        $appOwnersUri = @{}
        foreach ($principalId in @($tier0Sp.Keys)) {
            $found = @(Get-BatchCollection $pass2 $appQueryUri[$principalId])
            if ($found.Count -eq 0) { continue }
            $appObject[$principalId] = $found[0]
            $appOwnersUri[$principalId] = "/applications/$($found[0].id)/owners?`$select=$principalSelect"
        }

        $pass3 = Invoke-GraphBatchGet @($appOwnersUri.Values)

        $paths = [System.Collections.Generic.List[Object]]::new()

        foreach ($roleKey in @($roleHolders.Keys)) {
            $role = $privilegedRoles[$roleKey]
            $roleName = "$($role.displayName)"
            $roleDetail = "$($role.description)"
            $isControlPlane = $controlPlaneRoleIds.ContainsKey($roleKey)

            foreach ($holder in $roleHolders[$roleKey]) {
                $principalId = "$($holder.PrincipalId)"
                if (-not $holderObjects.ContainsKey($principalId)) { continue }
                $object = $holderObjects[$principalId]
                $kind = Get-PrincipalKind $object
                $objectLabel = "$($object.displayName)"

                if ($kind -eq 'Group') {
                    foreach ($member in @(Get-BatchCollection $pass2 $groupMembersUri[$principalId])) {
                        if (-not (Test-EntryCandidate $member $controlPlaneHolders)) { continue }
                        $paths.Add((New-PathRecord $roleKey $roleName 'Directory Role' $roleDetail $isControlPlane $member @("Member of group '$objectLabel'", "Group holds role '$roleName'") $holder.Assignment $principalId $objectLabel 'Group' "carries the '$roleName' role assignment and exposes it to its members and owners"))
                    }
                    foreach ($owner in @(Get-BatchCollection $pass2 $groupOwnersUri[$principalId])) {
                        if (-not (Test-EntryCandidate $owner $controlPlaneHolders)) { continue }
                        $paths.Add((New-PathRecord $roleKey $roleName 'Directory Role' $roleDetail $isControlPlane $owner @("Owns group '$objectLabel' (microsoft.directory/groups/members/update)", "Adds self as a member of '$objectLabel'", "Group holds role '$roleName'") $holder.Assignment $principalId $objectLabel 'Group' "carries the '$roleName' role assignment and exposes it to its members and owners"))
                    }
                }
                elseif ($kind -eq 'ServicePrincipal') {
                    foreach ($owner in @(Get-BatchCollection $pass2 $holderSpOwnersUri[$principalId])) {
                        if (-not (Test-EntryCandidate $owner $controlPlaneHolders)) { continue }
                        $paths.Add((New-PathRecord $roleKey $roleName 'Directory Role' $roleDetail $isControlPlane $owner @("Owns service principal '$objectLabel' (microsoft.directory/servicePrincipals/credentials/update)", "Adds a credential and authenticates as '$objectLabel'", "Service principal holds role '$roleName'") $holder.Assignment $principalId $objectLabel 'ServicePrincipal' "holds the '$roleName' role assignment and can be impersonated by its owners"))
                    }
                }
            }
        }

        $unownedPrivilegedApps = [System.Collections.Generic.List[Object]]::new()

        foreach ($principalId in @($tier0Sp.Keys)) {
            $sp = $tier0Sp[$principalId]
            $spLabel = "$($sp.displayName)"
            $permissions = ($tier0Principals[$principalId] -join ', ')
            $sinkKey = "sp:$principalId"
            $sinkDetail = "Service principal holding tier-0 Microsoft Graph application permissions: $permissions"
            if (-not [string]::IsNullOrWhiteSpace("$($sp.appOwnerOrganizationId)") -and "$($sp.appOwnerOrganizationId)" -ne $tenantId) {
                $sinkDetail = "$sinkDetail. This is a multi-tenant application homed in external tenant $($sp.appOwnerOrganizationId)"
            }

            $spOwners = @(Get-BatchCollection $pass1 $tier0SpOwnersUri[$principalId])
            foreach ($owner in $spOwners) {
                if (-not (Test-EntryCandidate $owner $controlPlaneHolders)) { continue }
                $paths.Add((New-PathRecord $sinkKey $spLabel 'Privileged Application' $sinkDetail $true $owner @("Owns service principal '$spLabel' (microsoft.directory/servicePrincipals/credentials/update)", "Adds a credential and authenticates as '$spLabel'", "Application identity holds $permissions") 'Standing' "sp:$principalId" $spLabel 'ServicePrincipal' 'exposes credential management to its service principal owners'))
            }

            $appOwners = @()
            if ($appOwnersUri.ContainsKey($principalId)) {
                $appOwners = @(Get-BatchCollection $pass3 $appOwnersUri[$principalId])
                $appLabel = "$($appObject[$principalId].displayName)"
                $appObjectId = "$($appObject[$principalId].id)"
                foreach ($owner in $appOwners) {
                    if (-not (Test-EntryCandidate $owner $controlPlaneHolders)) { continue }
                    $paths.Add((New-PathRecord $sinkKey $spLabel 'Privileged Application' $sinkDetail $true $owner @("Owns app registration '$appLabel' (microsoft.directory/applications/credentials/update)", "Adds a credential and authenticates as '$spLabel'", "Application identity holds $permissions") 'Standing' "app:$appObjectId" $appLabel 'Application' 'exposes credential management to its app registration owners'))
                }
            }

            if ($spOwners.Count -eq 0 -and $appOwners.Count -eq 0) {
                $unownedPrivilegedApps.Add([PSCustomObject]@{
                        DisplayName = $spLabel
                        AppId       = "$($sp.appId)"
                        Permissions = $permissions
                    })
            }
        }

        $coverageNotes = [System.Collections.Generic.List[String]]::new()
        if (-not $pimCoverage) { $coverageNotes.Add('No Privileged Identity Management eligibility data was returned, so eligible-but-not-active paths are not represented. This is expected in a tenant without Microsoft Entra ID P2.') }
        if ($scopedOutCount -gt 0) { $coverageNotes.Add("$scopedOutCount privileged role assignment(s) scoped to an administrative unit rather than the tenant root were excluded, because an administrative-unit-scoped assignment is not tenant control.") }
        if ($restrictedAuMembers.Count -gt 0) { $coverageNotes.Add("$($restrictedAuMembers.Count) object(s) sit in a restricted management administrative unit. Paths through them are annotated rather than excluded, because restricted management limits tenant-level administrators and does not remove object-owner rights.") }
        if ($credentialPolicyNote -ne 'None') { $coverageNotes.Add("$credentialPolicyNote.") }
        if (-not $isPrivilegedAvailable) { $coverageNotes.Add('The isPrivileged role property was not returned by this tenant, so privileged roles were derived from their allowedResourceActions instead.') }
        $coverage = ''
        if ($coverageNotes.Count -gt 0) { $coverage = 'Coverage notes: ' + ($coverageNotes -join ' ') }

        if ($paths.Count -eq 0 -and $unownedPrivilegedApps.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $criticalSinkCount = 0
        $allEntries = @{}
        $sinkKeys = @(@($paths) | ForEach-Object { $_.SinkKey } | Select-Object -Unique)

        foreach ($sinkKey in $sinkKeys) {
            $sinkPaths = @(@($paths) | Where-Object { $_.SinkKey -eq $sinkKey })
            if ($sinkPaths.Count -eq 0) { continue }
            $first = $sinkPaths[0]
            if ($first.IsControlPlane) { $criticalSinkCount = $criticalSinkCount + 1 }

            $entryIds = @(@($sinkPaths) | ForEach-Object { $_.EntryId } | Select-Object -Unique)
            foreach ($entryId in $entryIds) { $allEntries[$entryId] = $true }

            $shortest = 99
            foreach ($sinkPath in $sinkPaths) {
                if ($sinkPath.Hops.Count -lt $shortest) { $shortest = $sinkPath.Hops.Count }
            }

            $chokepointCounts = @{}
            $chokepointMeta = @{}
            foreach ($sinkPath in $sinkPaths) {
                $viaKey = "$($sinkPath.ViaId)"
                if ([string]::IsNullOrWhiteSpace($viaKey)) { continue }
                if (-not $chokepointCounts.ContainsKey($viaKey)) {
                    $chokepointCounts[$viaKey] = 0
                    $chokepointMeta[$viaKey] = $sinkPath
                }
                $chokepointCounts[$viaKey] = $chokepointCounts[$viaKey] + 1
            }
            $chokepointHits = 0
            $chokepointVia = $null
            foreach ($viaKey in @($chokepointCounts.Keys)) {
                if ($chokepointCounts[$viaKey] -gt $chokepointHits) {
                    $chokepointHits = $chokepointCounts[$viaKey]
                    $chokepointVia = $chokepointMeta[$viaKey]
                }
            }

            $guestCount = @(@($sinkPaths) | Where-Object { $_.EntryGuest -eq $true }).Count
            $restrictedHits = 0
            foreach ($entryId in $entryIds) {
                if ($restrictedAuMembers.ContainsKey($entryId)) { $restrictedHits = $restrictedHits + 1 }
            }
            $reach = 'Privileged but not control plane'
            if ($first.IsControlPlane) { $reach = 'Full tenant control' }

            $blocks = [System.Collections.Generic.List[Object]]::new()
            $blocks.Add([PSCustomObject]@{
                    Name                  = 'Sink'
                    'Sink Type'           = "$($first.SinkType)"
                    'Reach'               = $reach
                    'Detail'              = "$($first.SinkDetail)"
                    'Escalation Paths'    = $sinkPaths.Count
                    'Entry Identities'    = $entryIds.Count
                    'Guest Entry Points'  = $guestCount
                    'Shortest Path Hops'  = $shortest
                    'In Restricted AU'    = $restrictedHits
                    'Credential Controls' = $credentialPolicyNote
                })
            $chokeName = 'None identified'
            $chokeType = 'None'
            $chokeWhy = 'Every path to this sink reaches it through a different object, so no single change cuts more than one path'
            $chokeAction = 'Remediate each listed path individually'
            if ($chokepointHits -le 1) { $chokepointVia = $null; $chokepointHits = 0 }
            if ($null -ne $chokepointVia) {
                $chokeName = "$($chokepointVia.ViaLabel)"
                $chokeType = "$($chokepointVia.ViaKind)"
                $chokeWhy = "This object $($chokepointVia.ViaRelation)"
                $chokeAction = "Remove the ownership or membership edges on '$chokeName' first. It cuts more paths to this sink than any other single change."
            }
            $blocks.Add([PSCustomObject]@{
                    Name        = 'Chokepoint'
                    'Object'    = $chokeName
                    'Type'      = $chokeType
                    'Why'       = $chokeWhy
                    'Paths Cut' = $chokepointHits
                    'Action'    = $chokeAction
                })

            $listed = 0
            foreach ($sinkPath in (@($sinkPaths) | Sort-Object -Property @{ Expression = { $_.Hops.Count } })) {
                if ($listed -ge $maxPathsListedPerSink) { break }
                $listed = $listed + 1
                $chain = @($sinkPath.EntryLabel) + @($sinkPath.Hops)
                $block = [PSCustomObject]@{
                    Name              = "Path $listed"
                    'Entry Principal' = "$($sinkPath.EntryLabel)"
                    'Entry Type'      = "$($sinkPath.EntryKind)"
                    'Entry Is Guest'  = "$($sinkPath.EntryGuest)"
                    'Chain'           = ($chain -join ' -> ')
                    'Hops'            = $sinkPath.Hops.Count
                    'Assignment'      = "$($sinkPath.Assignment)"
                }
                if ($restrictedAuMembers.ContainsKey($sinkPath.EntryId)) {
                    Add-Member -InputObject $block -NotePropertyName 'Restricted Management AU' -NotePropertyValue $restrictedAuMembers[$sinkPath.EntryId]
                }
                $blocks.Add($block)
            }

            if ($sinkPaths.Count -gt $listed) {
                $blocks.Add([PSCustomObject]@{
                        Name           = 'Paths Not Listed'
                        'Count'        = ($sinkPaths.Count - $listed)
                        'Reason'       = "Output is capped at $maxPathsListedPerSink paths per sink for readability"
                        'Where To Find' = 'The complete path set for this sink is in the per-inspector file under Findings_JSON'
                    })
            }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($first.SinkName)"
                    Prop  = $blocks.ToArray()
                    State = ''
                })
        }

        foreach ($app in $unownedPrivilegedApps) {
            $rows.Add([PSCustomObject]@{
                    Name  = "$($app.DisplayName)"
                    Prop  = @(
                        [PSCustomObject]@{
                            Name        = 'Sink'
                            'Sink Type' = 'Privileged Application'
                            'Reach'     = 'Full tenant control'
                            'Detail'    = "Service principal holding tier-0 Microsoft Graph application permissions: $($app.Permissions)"
                            'AppId'     = "$($app.AppId)"
                            'Owners'    = 'None'
                        },
                        [PSCustomObject]@{
                            Name     = 'Accountability Gap'
                            'Issue'  = 'No owner is assigned to the application registration or its service principal'
                            'Action' = 'Assign a named internal owner or decommission the application, and set serviceManagementReference on the application object'
                        }
                    )
                    State = ''
                })
        }

        $finding.AffectedObjects = $rows

        Return $finding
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

Return Inspect-EntraPrivilegeEscalationPaths
