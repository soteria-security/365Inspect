$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-UnscopedExchangeAppPermissions {
    Try {
        # Exchange data permissions that application scoping actually governs. This is the
        # permission set Microsoft documents as constrainable by an Application Access Policy,
        # which is also the set that is tenant-wide by default when granted in Microsoft Entra ID.
        # Reference: https://learn.microsoft.com/en-us/exchange/permissions-exo/application-access-policies
        $scopablePermissions = @(
            'Mail.Read',
            'Mail.ReadBasic',
            'Mail.ReadBasic.All',
            'Mail.ReadWrite',
            'Mail.Send',
            'MailboxSettings.Read',
            'MailboxSettings.ReadWrite',
            'Calendars.Read',
            'Calendars.ReadWrite',
            'Contacts.Read',
            'Contacts.ReadWrite',
            'full_access_as_app'
        )

        # Permissions that allow sending mail as any user, mutating mail content, or full EWS
        # access. Unscoped, these are the impersonation-grade exposures and drive the Critical
        # branch. The remaining scopable permissions drive the High branch.
        $writeTierPermissions = @(
            'Mail.Send',
            'Mail.ReadWrite',
            'full_access_as_app'
        )

        # Permissions that functionally contain other permissions. A tenant-wide grant of the key
        # gives the application everything in its value list, so a scoped RBAC assignment for one
        # of those is not a restriction: the application already reaches every mailbox by the
        # wider grant. Matching RBAC assignments to Entra grants by exact string misses precisely
        # the case the comparison exists to catch. full_access_as_app is the EWS application
        # permission whose app-only flow impersonates any mailbox in the tenant, which covers the
        # mail, calendar, and contact data every Application role grants.
        # Reference: https://learn.microsoft.com/en-us/exchange/client-developer/exchange-web-services/how-to-authenticate-an-ews-application-by-using-oauth
        $permissionImplications = @{
            'full_access_as_app'        = @('Mail.Read', 'Mail.ReadBasic', 'Mail.ReadBasic.All', 'Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.Read', 'MailboxSettings.ReadWrite', 'Calendars.Read', 'Calendars.ReadWrite', 'Contacts.Read', 'Contacts.ReadWrite', 'MailboxFolder.Read.All', 'MailboxFolder.ReadWrite.All', 'MailboxItem.Read.All', 'EWS.AccessAsApp')
            'Mail.ReadWrite'            = @('Mail.Read', 'Mail.ReadBasic')
            'Mail.Read'                 = @('Mail.ReadBasic')
            'MailboxSettings.ReadWrite' = @('MailboxSettings.Read')
            'Calendars.ReadWrite'       = @('Calendars.Read')
            'Contacts.ReadWrite'        = @('Contacts.Read')
        }

        # Exchange Online application roles and the Microsoft Graph permissions each one carries.
        # Composite roles expand to their component permissions so an RBAC assignment can be
        # matched against a Microsoft Entra grant for the same permission.
        # Reference: https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac
        $applicationRoleMap = [ordered]@{
            'Application Mail.Read'                  = @('Mail.Read')
            'Application Mail.ReadBasic'             = @('Mail.ReadBasic')
            'Application Mail.ReadWrite'             = @('Mail.ReadWrite')
            'Application Mail.Send'                  = @('Mail.Send')
            'Application MailboxSettings.Read'       = @('MailboxSettings.Read')
            'Application MailboxSettings.ReadWrite'  = @('MailboxSettings.ReadWrite')
            'Application Calendars.Read'             = @('Calendars.Read')
            'Application Calendars.ReadWrite'        = @('Calendars.ReadWrite')
            'Application Contacts.Read'              = @('Contacts.Read')
            'Application Contacts.ReadWrite'         = @('Contacts.ReadWrite')
            'Application MailboxFolder.Read'         = @('MailboxFolder.Read.All')
            'Application MailboxFolder.ReadWrite'    = @('MailboxFolder.ReadWrite.All')
            'Application MailboxItem.Read'           = @('MailboxItem.Read.All')
            'Application MailboxItem.Export'         = @('MailboxItem.Export.All')
            'Application MailboxItem.ImportExport'   = @('MailboxItem.ImportExport.All')
            'Application Mail Full Access'           = @('Mail.ReadWrite', 'Mail.Send')
            'Application Exchange Full Access'       = @('Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.ReadWrite', 'Calendars.ReadWrite', 'Contacts.ReadWrite')
            'Application EWS.AccessAsApp'            = @('EWS.AccessAsApp')
            'Application SMTP.SendAsApp'             = @('SMTP.SendAsApp')
            'Application MailboxConfigItem.Read'     = @('MailboxConfigItem.Read')
            'Application MailboxConfigItem.ReadWrite' = @('MailboxConfigItem.ReadWrite')
            'Application MailTips.ReadBasic.All'     = @('MailTips.ReadBasic.All')
        }

        # Known Microsoft first-party owner tenants - same allowlist used by other inspectors in
        # this repo. First-party applications hold tenant-wide mail permissions by design and
        # cannot be scoped by the customer, so including them would be pure noise.
        $microsoftOwnerTenants = @(
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
            '72f988bf-86f1-41af-91ab-2d7cd011db47',
            '9188040d-6c67-4c5b-b112-36a304b66dad'
        )

        # ---------------------------------------------------------------------------------
        # Exchange Online scoping configuration.
        #
        # Cached in globals because Inspect-ApplicationAccessPolicyHygiene and
        # Inspect-ExchangeAppRBACScoping read the same three data sets. Each population block is
        # self-contained, so any of the three inspectors can run alone (for example under
        # -SelectedInspectors) and still populate what it needs.
        #
        # Memo stamp. These caches live in global scope and therefore survive for the life of the
        # PowerShell session, not the run. Without the stamp a second 365Inspect run in the same
        # session reuses the first run's Exchange data, which against a different tenant would
        # apply one tenant's scoping configuration to another tenant's applications. The schema
        # suffix additionally invalidates caches written by an older build of these files.
        # ---------------------------------------------------------------------------------

        # The run id is what makes these caches run-scoped rather than session-scoped, which is
        # their intended lifetime: one run pays for the Exchange reads once, and the next run
        # always reads fresh. Without it a second run in the same PowerShell session replays the
        # first run's snapshot, so a change made to the tenant between the two runs is invisible
        # and nothing in the output says so. The tenant domain guards against applying one
        # tenant's data to another, and v2 marks the memo shape: the service principal memo stores
        # an object per application rather than a bare AppId string, and the RBAC memo carries the
        # scope type separately.
        $memoStamp = "$($global:tenantDomain)|$($global:SoteriaRunId)|exo-app-scoping-v2"

        # Legacy Application Access Policies. This is the only mechanism that constrains a
        # permission granted in Microsoft Entra ID, which is why its absence is the core signal.
        # The orchestrator invokes inspectors with the warning stream redirected to null
        # (365Inspect.ps1:908), so Write-Warning diagnostics never reach the operator. Capture the
        # failure reason onto the memo instead and surface it in the finding itself.
        if ($null -eq $global:SoteriaExoAppAccessPolicies -or "$($global:SoteriaExoAppAccessPolicies.Stamp)" -ne $memoStamp) {
            $aapState = @{ Available = $false; Data = @(); Error = ''; ErrorType = ''; Stamp = $memoStamp }
            $errorMark = $Error.Count
            Try {
                $aapState.Data = @(Get-ApplicationAccessPolicy -ErrorAction Stop)
                $aapState.Available = $true
            }
            Catch {
                $aapState.Error = "$($_.Exception.Message)"
                $aapState.ErrorType = "$($_.Exception.GetType().FullName)"
                Write-Warning "Get-ApplicationAccessPolicy could not be read: $($_.Exception.Message)"
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
            $global:SoteriaExoAppAccessPolicies = $aapState
        }

        # Exchange service principal references. These are pointers to Microsoft Entra service
        # principals and are the bridge from an RBAC assignment (which identifies the assignee by
        # object ID or display name) back to an AppId.
        if ($null -eq $global:SoteriaExoServicePrincipalMap -or "$($global:SoteriaExoServicePrincipalMap.Stamp)" -ne $memoStamp) {
            $spState = @{ Available = $false; Data = @{}; Error = ''; Stamp = $memoStamp }
            $errorMark2 = $Error.Count
            Try {
                $exoServicePrincipals = @(Get-ServicePrincipal -ErrorAction Stop)
                foreach ($exoSp in $exoServicePrincipals) {
                    $exoAppId = "$($exoSp.AppId)"
                    if ([string]::IsNullOrWhiteSpace($exoAppId)) { continue }
                    # Carry the display name alongside the AppId. A role assignment identifies its
                    # assignee by object ID, so without the name a finding can only report a bare
                    # GUID and the reader cannot tell which application is involved.
                    $spEntry = [PSCustomObject]@{ AppId = $exoAppId; DisplayName = "$($exoSp.DisplayName)" }
                    # Index by every identifier an assignment might carry.
                    foreach ($alias in @("$($exoSp.ObjectId)", "$($exoSp.DisplayName)", $exoAppId)) {
                        if (-not [string]::IsNullOrWhiteSpace($alias)) {
                            $spState.Data[$alias.ToLower()] = $spEntry
                        }
                    }
                }
                $spState.Available = $true
            }
            Catch {
                $spState.Error = "$($_.Exception.Message)"
                Write-Warning "Get-ServicePrincipal (Exchange Online) could not be read: $($_.Exception.Message)"
                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
            }
            $global:SoteriaExoServicePrincipalMap = $spState
        }

        # RBAC for Applications assignments. ServicePrincipal is not a documented value for
        # -RoleAssigneeType, so assignments are enumerated one application role at a time and
        # filtered on the returned assignee type rather than server-side.
        if ($null -eq $global:SoteriaExoAppRbacAssignments -or "$($global:SoteriaExoAppRbacAssignments.Stamp)" -ne $memoStamp) {
            $rbacState = @{
                Available   = $false
                Data        = [System.Collections.Generic.List[Object]]::new()
                Error       = ''
                RolesQueried = 0
                RolesFailed = 0
                RolesTotal  = $applicationRoleMap.Count
                FailedRoles = [System.Collections.Generic.List[String]]::new()
                Stamp       = $memoStamp
            }
            foreach ($roleName in $applicationRoleMap.Keys) {
                $errorMark = $Error.Count
                Try {
                    $roleAssignments = @(Get-ManagementRoleAssignment -Role $roleName -ErrorAction Stop)
                    $rbacState.RolesQueried++
                }
                Catch {
                    # A role that cannot be queried is a hole in coverage, not an absence of
                    # assignments. Record every failure by name: keeping only the first message
                    # would let one error stand in for any number of unqueried roles, and the
                    # count is what tells the operator how much of the tenant went unexamined.
                    $rbacState.RolesFailed++
                    $rbacState.FailedRoles.Add("$($roleName): $($_.Exception.Message)")
                    if ([string]::IsNullOrEmpty($rbacState.Error)) { $rbacState.Error = "$($_.Exception.Message)" }
                    While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                    Continue
                }

                foreach ($assignment in $roleAssignments) {
                    $assigneeType = if ($assignment.PSObject.Properties.Name -contains 'RoleAssigneeType') { "$($assignment.RoleAssigneeType)" } else { '' }
                    if ($assigneeType -and $assigneeType -ne 'ServicePrincipal') { continue }

                    # Scope property naming on the returned object is not documented for
                    # application assignments, so read whichever of the known scope properties
                    # carries a value. An assignment with none of them is organization-wide. The
                    # type is kept apart from the value because only a management scope can be
                    # resolved and measured for breadth downstream.
                    $scopeType = ''
                    $scopeValue = ''
                    foreach ($scopeProperty in @('CustomResourceScope', 'CustomRecipientWriteScope', 'RecipientAdministrativeUnitScope', 'RecipientGroupScope')) {
                        if ($assignment.PSObject.Properties.Name -contains $scopeProperty) {
                            $candidateScope = "$($assignment.$scopeProperty)"
                            if (-not [string]::IsNullOrWhiteSpace($candidateScope)) {
                                $scopeType = $scopeProperty
                                $scopeValue = $candidateScope
                                break
                            }
                        }
                    }

                    $assigneeName = "$($assignment.RoleAssigneeName)"
                    $resolvedAppId = ''
                    $resolvedDisplayName = ''
                    if ($global:SoteriaExoServicePrincipalMap.Available -and -not [string]::IsNullOrWhiteSpace($assigneeName)) {
                        $assigneeKey = $assigneeName.ToLower()
                        if ($global:SoteriaExoServicePrincipalMap.Data.ContainsKey($assigneeKey)) {
                            $spEntry = $global:SoteriaExoServicePrincipalMap.Data[$assigneeKey]
                            $resolvedAppId = "$($spEntry.AppId)"
                            $resolvedDisplayName = "$($spEntry.DisplayName)"
                        }
                    }

                    # Shape must match the block in Inspect-ExchangeAppRBACScoping exactly, because
                    # whichever inspector runs first populates the memo the other one reads.
                    $rbacState.Data.Add([PSCustomObject]@{
                            RoleName            = $roleName
                            Permissions         = $applicationRoleMap[$roleName]
                            AssigneeName        = $assigneeName
                            ResolvedAppId       = $resolvedAppId
                            ResolvedDisplayName = $resolvedDisplayName
                            Scope               = if ([string]::IsNullOrWhiteSpace($scopeType)) { '' } else { "$($scopeType): $scopeValue" }
                            ScopeType           = $scopeType
                            ScopeValue          = $scopeValue
                            IsScoped            = (-not [string]::IsNullOrWhiteSpace($scopeType))
                            AssignmentName      = "$($assignment.Name)"
                        })
                }
            }
            if ($rbacState.RolesQueried -gt 0) { $rbacState.Available = $true }
            $global:SoteriaExoAppRbacAssignments = $rbacState
        }

        $aapAvailable = $global:SoteriaExoAppAccessPolicies.Available
        $accessPolicies = @($global:SoteriaExoAppAccessPolicies.Data)
        $rbacAssignments = @($global:SoteriaExoAppRbacAssignments.Data)
        # Distinguish "no assignment exists" from "some roles could not be read". Both render as
        # an empty match set, and only the first of them is a clean result.
        $rbacAvailable = $global:SoteriaExoAppRbacAssignments.Available
        $rbacPartial = ($global:SoteriaExoAppRbacAssignments.RolesFailed -gt 0)

        # ---------------------------------------------------------------------------------
        # Microsoft Entra application grants.
        # ---------------------------------------------------------------------------------

        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()
        $query = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals?`$filter=servicePrincipalType eq 'Application'&`$count=true&`$top=999")
        if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        while ($null -ne $query.'@odata.nextlink') {
            Try {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
            }
            Catch {
                If ($_.Exception.Message -match "(429)") {
                    Start-Sleep -Seconds 5
                    $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                    if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
                }
                Else {
                    Throw
                }
            }
        }

        # Resource service principal appRole cache, keyed by resourceId. Both Microsoft Graph and
        # Office 365 Exchange Online (which publishes full_access_as_app) resolve through it.
        $resourceCache = @{}

        $rows = [System.Collections.Generic.List[Object]]::new()

        foreach ($sp in $servicePrincipals) {
            if ($microsoftOwnerTenants -contains $sp.appOwnerOrganizationId) { continue }

            $assignments = [System.Collections.Generic.List[Object]]::new()
            $errorMark = $Error.Count
            Try {
                $assignmentQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals/$($sp.id)/appRoleAssignments")
                if ($null -ne $assignmentQuery.Value) { $assignments.AddRange($assignmentQuery.Value) }
                while ($null -ne $assignmentQuery.'@odata.nextlink') {
                    $assignmentQuery = (Invoke-GraphRequest -Method GET -Uri "$($assignmentQuery.'@odata.nextlink')")
                    if ($null -ne $assignmentQuery.Value) { $assignments.AddRange($assignmentQuery.Value) }
                }
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                If ($_.Exception.Message -match "(429)") {
                    Start-Sleep -Seconds 5
                    $assignmentQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals/$($sp.id)/appRoleAssignments")
                    if ($null -ne $assignmentQuery.Value) { $assignments.AddRange($assignmentQuery.Value) }
                }
                Else {
                    Continue
                }
            }

            if ($assignments.Count -eq 0) { continue }

            $grantedScopable = [System.Collections.Generic.List[String]]::new()

            foreach ($assignment in $assignments) {
                $resourceId = $assignment.resourceId
                $appRoleId = $assignment.appRoleId

                if (-not $resourceCache.ContainsKey($resourceId)) {
                    $errorMark3 = $Error.Count
                    Try {
                        $resourceSp = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals/$resourceId`?`$select=id,displayName,appRoles")
                        $resourceCache[$resourceId] = @{
                            DisplayName = $resourceSp.displayName
                            Roles       = @{}
                        }
                        foreach ($role in $resourceSp.appRoles) {
                            $resourceCache[$resourceId].Roles[$role.id] = $role.value
                        }
                    }
                    Catch {
                        $resourceCache[$resourceId] = @{
                            DisplayName = $assignment.resourceDisplayName
                            Roles       = @{}
                        }
                        While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
                    }
                }

                $permissionName = $resourceCache[$resourceId].Roles[$appRoleId]
                if ([string]::IsNullOrEmpty($permissionName)) { continue }

                if (($scopablePermissions -contains $permissionName) -and ($grantedScopable -notcontains $permissionName)) {
                    $grantedScopable.Add($permissionName)
                }
            }

            if ($grantedScopable.Count -eq 0) { continue }

            # Application Access Policies covering this AppId. Only RestrictAccess constrains an
            # application to a mailbox subset; DenyAccess is a deny list that leaves every mailbox
            # outside the named group reachable, including mailboxes created later.
            $appIdKey = "$($sp.appId)".ToLower()
            $restrictPolicies = @($accessPolicies | Where-Object { "$($_.AppId)".ToLower() -eq $appIdKey -and "$($_.AccessRight)" -eq 'RestrictAccess' })
            $denyPolicies = @($accessPolicies | Where-Object { "$($_.AppId)".ToLower() -eq $appIdKey -and "$($_.AccessRight)" -eq 'DenyAccess' })

            # An application constrained by a RestrictAccess policy is scoped. Where it also holds
            # an RBAC assignment the two mechanisms can interact badly, but that overlap is
            # reported by Inspect-ExchangeAppRBACScoping rather than duplicated here.
            if ($aapAvailable -and $restrictPolicies.Count -gt 0) { continue }

            # RBAC assignments for this application whose permissions overlap the Entra grants.
            # Where such an assignment exists and is scoped, the administrator intended to
            # restrict this application but the Entra grant left in place defeats it.
            # Expand the Entra grants to everything they functionally include before comparing, so
            # an RBAC assignment is matched against what the grant actually permits rather than
            # against the literal permission string. Without this, an application holding
            # full_access_as_app reports no matching RBAC assignment while carrying one.
            $grantedEffective = [System.Collections.Generic.List[String]]::new()
            foreach ($granted in $grantedScopable) {
                if ($grantedEffective -notcontains $granted) { $grantedEffective.Add($granted) }
                if ($permissionImplications.ContainsKey($granted)) {
                    foreach ($impliedPermission in $permissionImplications[$granted]) {
                        if ($grantedEffective -notcontains $impliedPermission) { $grantedEffective.Add($impliedPermission) }
                    }
                }
            }

            $matchingRbac = [System.Collections.Generic.List[Object]]::new()
            foreach ($rbacRow in $rbacAssignments) {
                if ([string]::IsNullOrWhiteSpace($rbacRow.ResolvedAppId)) { continue }
                if ($rbacRow.ResolvedAppId.ToLower() -ne $appIdKey) { continue }
                $overlap = @($rbacRow.Permissions | Where-Object { $grantedEffective -contains $_ })
                if ($overlap.Count -gt 0) { $matchingRbac.Add($rbacRow) }
            }
            $scopedRbac = @($matchingRbac | Where-Object { $_.IsScoped })

            $writeTierGranted = @($grantedScopable | Where-Object { $writeTierPermissions -contains $_ })

            if (-not $aapAvailable) {
                $scopingState = 'Undetermined - Exchange Online scoping configuration could not be read'
                $rowCategory = 'Undetermined'
            }
            elseif ($scopedRbac.Count -gt 0) {
                $scopingState = 'Scoping defeated - a resource-scoped Exchange RBAC assignment exists but the tenant-wide Microsoft Entra grant was not removed'
                $rowCategory = 'ScopingDefeated'
            }
            else {
                $scopingState = 'Unscoped - tenant-wide Microsoft Entra grant with no Application Access Policy restricting it'
                $rowCategory = 'Unscoped'
            }

            $policyDescription = if ($restrictPolicies.Count -gt 0) {
                "RestrictAccess policy present (scope: $(($restrictPolicies | ForEach-Object { "$($_.ScopeName)" }) -join ', '))"
            }
            elseif ($denyPolicies.Count -gt 0) {
                "DenyAccess policy only (scope: $(($denyPolicies | ForEach-Object { "$($_.ScopeName)" }) -join ', ')). A deny list leaves every mailbox outside the group reachable."
            }
            elseif (-not $aapAvailable) { 'Unknown' }
            else { 'None' }

            $rbacDescription = if ($matchingRbac.Count -gt 0) {
                (($matchingRbac | ForEach-Object {
                        if ($_.IsScoped) { "$($_.RoleName) [$($_.Scope)]" } else { "$($_.RoleName) [organization-wide]" }
                    }) -join '; ')
            }
            elseif (-not $rbacAvailable) { 'Unknown. Application role assignments could not be enumerated' }
            elseif ($rbacPartial) { "None found, but only $($global:SoteriaExoAppRbacAssignments.RolesQueried) of $($global:SoteriaExoAppRbacAssignments.RolesTotal) application roles could be queried" }
            else { 'None' }

            $row = [PSCustomObject]@{
                Name  = $sp.displayName
                Prop  = [PSCustomObject]@{
                    'AppId'                     = $sp.appId
                    'Publisher'                 = if ([string]::IsNullOrEmpty($sp.publisherName)) { 'None' } else { $sp.publisherName }
                    'AppOwnerTenant'            = if ([string]::IsNullOrEmpty($sp.appOwnerOrganizationId)) { 'Unknown' } else { $sp.appOwnerOrganizationId }
                    'VerifiedPublisher'         = if ($null -ne $sp.verifiedPublisher.verifiedPublisherId) { 'Yes' } else { 'No' }
                    'TenantWidePermissions'     = ($grantedScopable -join ', ')
                    'HighestExposure'           = if ($writeTierGranted.Count -gt 0) { 'Can send mail as any user, modify mail in any mailbox, or access all mailboxes through EWS' } else { 'Can read mail, calendar, contact, or mailbox setting data in every mailbox' }
                    'ApplicationAccessPolicy'   = $policyDescription
                    'ExchangeRBACAssignments'   = $rbacDescription
                    'ScopingState'              = $scopingState
                }
                State = ''
            }

            # Carried alongside the row so the discriminator can be computed without re-parsing
            # the rendered property strings.
            Add-Member -InputObject $row -NotePropertyName 'Category' -NotePropertyValue $rowCategory
            Add-Member -InputObject $row -NotePropertyName 'WriteTier' -NotePropertyValue ($writeTierGranted.Count -gt 0)

            $rows.Add($row)

            [PSCustomObject]@{
                'Application Name'       = $sp.displayName
                'AppId'                  = $sp.appId
                'Publisher'              = $row.Prop.Publisher
                'AppOwnerTenant'         = $row.Prop.AppOwnerTenant
                'VerifiedPublisher'      = $row.Prop.VerifiedPublisher
                'TenantWidePermissions'  = $row.Prop.TenantWidePermissions
                'ApplicationAccessPolicy' = $row.Prop.ApplicationAccessPolicy
                'ExchangeRBACAssignments' = $row.Prop.ExchangeRBACAssignments
                'ScopingState'           = $row.Prop.ScopingState
            } | Export-Csv (Join-Path $path 'Unscoped_Exchange_App_Permissions.csv') -NoTypeInformation -Append
        }

        If ($rows.Count -eq 0) { Return $null }

        # Where the Exchange side could not be read, lead with why. Without this the finding says
        # only that the state is unknown, and the operator has no way to tell a permissions
        # problem from a cmdlet that is unavailable in this cloud or auth mode.
        if (-not $aapAvailable) {
            $rbacMemo = $global:SoteriaExoAppRbacAssignments
            $spMemo = $global:SoteriaExoServicePrincipalMap
            $rows.Insert(0, [PSCustomObject]@{
                    Name  = 'Why the scoping state could not be determined'
                    Prop  = [PSCustomObject]@{
                        'Get-ApplicationAccessPolicy' = 'Failed'
                        'FailureReason'               = if ([string]::IsNullOrWhiteSpace($global:SoteriaExoAppAccessPolicies.Error)) { 'Not recorded' } else { $global:SoteriaExoAppAccessPolicies.Error }
                        'FailureType'                 = if ([string]::IsNullOrWhiteSpace($global:SoteriaExoAppAccessPolicies.ErrorType)) { 'Not recorded' } else { $global:SoteriaExoAppAccessPolicies.ErrorType }
                        'Get-ServicePrincipal'        = if ($spMemo.Available) { 'Succeeded' } else { "Failed: $($spMemo.Error)" }
                        'ApplicationRoleEnumeration'  = if ($rbacMemo.Available) { "$(if ($rbacMemo.RolesFailed -gt 0) { 'Partial' } else { 'Succeeded' }) ($($rbacMemo.RolesQueried) of $($rbacMemo.RolesTotal) roles queried, $($rbacMemo.RolesFailed) failed, $(@($rbacMemo.Data).Count) assignments found)" } else { "Failed: $($rbacMemo.Error)" }
                        'Consequence'                 = 'The applications listed below hold tenant-wide Microsoft Entra grants to Exchange data. Whether any Application Access Policy constrains them is unknown, so they require manual confirmation.'
                    }
                    State = ''
                })
        }

        # Severity precedence. An unreadable Exchange configuration means no claim can be made at
        # all, so it outranks everything. Otherwise tenant-wide send or mail-write exposure is the
        # Critical case, whether it arises from no scoping at all or from a scoped RBAC assignment
        # that the surviving Entra grant unions away.
        $discriminator = if (-not $aapAvailable) { 'ScopingStateUndetermined' }
        elseif (@($rows | Where-Object { $_.WriteTier }).Count -gt 0) { 'UnscopedMailSendOrWrite' }
        elseif (@($rows | Where-Object { $_.Category -eq 'ScopingDefeated' }).Count -gt 0) { 'ScopingDefeatedByEntraGrant' }
        else { 'UnscopedMailRead' }

        $finding.AffectedObjects = $rows
        If ($discriminator -in @('ScopingStateUndetermined')) { Return $null }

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

Return Inspect-UnscopedExchangeAppPermissions
