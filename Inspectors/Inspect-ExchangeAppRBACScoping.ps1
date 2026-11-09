$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-ExchangeAppRBACScoping {
    Try {
        # Exchange Online application roles and the Microsoft Graph permissions each one carries.
        # Kept in sync with the identical table in Inspect-UnscopedExchangeAppPermissions.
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

        # Permissions an Application Access Policy is able to govern. An RBAC assignment carrying
        # a permission outside this set cannot widen a policy, because the policy never covered
        # that permission in the first place.
        # Reference: https://learn.microsoft.com/en-us/exchange/permissions-exo/application-access-policies
        $policyGovernedPermissions = @(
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
            'Contacts.ReadWrite'
        )

        # ---------------------------------------------------------------------------------
        # Exchange Online scoping configuration. Population blocks are duplicated across the
        # three inspectors in this family so each remains runnable alone under
        # -SelectedInspectors while a full run pays the cost once.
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

        # The orchestrator redirects the warning stream to null (365Inspect.ps1:908), so failure
        # reasons are captured onto the memo and surfaced in the finding rather than warned.
        if ($null -eq $global:SoteriaExoAppAccessPolicies -or "$($global:SoteriaExoAppAccessPolicies.Stamp)" -ne $memoStamp) {
            $aapState = @{ Available = $false; Data = @(); Error = ''; ErrorType = ''; Stamp = $memoStamp }
            Try {
                $aapState.Data = @(Get-ApplicationAccessPolicy -ErrorAction Stop)
                $aapState.Available = $true
            }
            Catch {
                $aapState.Error = "$($_.Exception.Message)"
                $aapState.ErrorType = "$($_.Exception.GetType().FullName)"
                Write-Warning "Get-ApplicationAccessPolicy could not be read: $($_.Exception.Message)"
            }
            $global:SoteriaExoAppAccessPolicies = $aapState
        }

        if ($null -eq $global:SoteriaExoServicePrincipalMap -or "$($global:SoteriaExoServicePrincipalMap.Stamp)" -ne $memoStamp) {
            $spState = @{ Available = $false; Data = @{}; Error = ''; Stamp = $memoStamp }
            Try {
                $exoServicePrincipals = @(Get-ServicePrincipal -ErrorAction Stop)
                foreach ($exoSp in $exoServicePrincipals) {
                    $exoAppId = "$($exoSp.AppId)"
                    if ([string]::IsNullOrWhiteSpace($exoAppId)) { continue }
                    # Carry the display name alongside the AppId. A role assignment identifies its
                    # assignee by object ID, so without the name the finding can only report a
                    # bare GUID and the reader cannot tell which application is involved.
                    $spEntry = [PSCustomObject]@{ AppId = $exoAppId; DisplayName = "$($exoSp.DisplayName)" }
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
            }
            $global:SoteriaExoServicePrincipalMap = $spState
        }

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
                    Continue
                }

                foreach ($assignment in $roleAssignments) {
                    $assigneeType = if ($assignment.PSObject.Properties.Name -contains 'RoleAssigneeType') { "$($assignment.RoleAssigneeType)" } else { '' }
                    if ($assigneeType -and $assigneeType -ne 'ServicePrincipal') { continue }

                    # Keep the scope type separate from its value. Only a management scope can be
                    # resolved and measured for breadth; an administrative unit or group scope
                    # cannot, and the combined display string cannot be taken apart again safely.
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

        # Management scopes, read in a single unfiltered call and indexed by name. Microsoft
        # documents that Get-ManagementScope returns every scope when -Identity names something
        # that does not exist, so a per-assignment lookup would silently substitute the entire
        # list for a missing scope and read the wrong filter.
        # Reference: https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-managementscope
        if ($null -eq $global:SoteriaExoManagementScopes -or "$($global:SoteriaExoManagementScopes.Stamp)" -ne $memoStamp) {
            $scopeState = @{ Available = $false; Data = @{}; Error = ''; Stamp = $memoStamp }
            Try {
                foreach ($managementScope in @(Get-ManagementScope -ErrorAction Stop)) {
                    $scopeName = "$($managementScope.Name)"
                    if ([string]::IsNullOrWhiteSpace($scopeName)) { continue }
                    # Probe for the filter property rather than assuming one name, matching how
                    # the scope properties on a role assignment are read above.
                    $scopeFilter = ''
                    foreach ($filterProperty in @('RecipientFilter', 'RecipientRestrictionFilter', 'Filter')) {
                        if ($managementScope.PSObject.Properties.Name -contains $filterProperty) {
                            $candidateFilter = "$($managementScope.$filterProperty)"
                            if (-not [string]::IsNullOrWhiteSpace($candidateFilter)) { $scopeFilter = $candidateFilter; break }
                        }
                    }
                    $scopeState.Data[$scopeName.ToLower()] = $scopeFilter
                }
                $scopeState.Available = $true
            }
            Catch {
                $scopeState.Error = "$($_.Exception.Message)"
            }
            $global:SoteriaExoManagementScopes = $scopeState
        }

        # No application role could be queried at all, which is a coverage gap rather than a clean
        # result. This is distinct from a tenant that has simply never adopted RBAC for
        # Applications, where the roles enumerate successfully and return no assignments.
        $rbacMemo = $global:SoteriaExoAppRbacAssignments
        if (-not $rbacMemo.Available) {
            $finding.AffectedObjects = @(
                [PSCustomObject]@{
                    Name  = 'Exchange RBAC for Applications assignments'
                    Prop  = [PSCustomObject]@{
                        'Result'        = 'Could not be enumerated'
                        'FailureReason' = if ([string]::IsNullOrWhiteSpace($rbacMemo.Error)) { 'Not recorded' } else { $rbacMemo.Error }
                        'RolesAttempted' = "$($rbacMemo.RolesTotal)"
                        'RolesFailed'   = "$($rbacMemo.RolesFailed)"
                        'Detail'        = 'No Exchange Online application role could be queried with the identity used for this assessment, so the presence and scoping of application role assignments is unknown.'
                    }
                    State = ''
                }
            )
            Return $finding
        }

        # Some roles answered and some did not. Whatever was found below is real, but it is not
        # the whole picture, and the roles that failed are exactly where an unreported assignment
        # would hide. The orchestrator discards the warning stream (365Inspect.ps1:908), so this
        # has to travel in the finding or it reaches nobody.
        $partialEnumeration = ($rbacMemo.RolesFailed -gt 0)
        $coverageRow = $null
        if ($partialEnumeration) {
            $coverageRow = [PSCustomObject]@{
                Name  = 'Application role enumeration was incomplete'
                Prop  = [PSCustomObject]@{
                    'RolesQueried'   = "$($rbacMemo.RolesQueried) of $($rbacMemo.RolesTotal)"
                    'RolesFailed'    = "$($rbacMemo.RolesFailed)"
                    'FailedRoles'    = (@($rbacMemo.FailedRoles) -join '; ')
                    'Detail'         = 'The roles listed above could not be queried, so any application role assignment held under them is absent from this finding. Treat the assignments reported here as a partial inventory.'
                }
                State = ''
            }
        }

        $rbacAssignments = @($rbacMemo.Data)
        if ($rbacAssignments.Count -eq 0) {
            # Nothing found across the roles that answered. That is a clean result only when every
            # role answered; otherwise the absence of assignments is unproven.
            if (-not $partialEnumeration) { Return $null }
            $finding.AffectedObjects = @($coverageRow)
            Return $finding
        }

        $accessPolicies = @($global:SoteriaExoAppAccessPolicies.Data)

        # AppIds carrying a RestrictAccess policy. Only those can be widened by an overlapping
        # RBAC assignment; a DenyAccess policy is already a deny list rather than a restriction.
        $appIdsWithRestrictPolicy = @{}
        foreach ($policy in $accessPolicies) {
            if ("$($policy.AccessRight)" -eq 'RestrictAccess') {
                $policyAppId = "$($policy.AppId)".ToLower()
                if (-not [string]::IsNullOrWhiteSpace($policyAppId)) { $appIdsWithRestrictPolicy[$policyAppId] = "$($policy.ScopeName)" }
            }
        }

        # A management scope narrows nothing unless its recipient filter excludes someone. Exchange
        # normalizes stored filters and appends negated clauses that exclude system and arbitration
        # mailboxes, so those are stripped before breadth is judged: they are infrastructure
        # exclusions present on every scope, not an expression of intent to restrict this one.
        Function Test-ScopeFilterIsUnbounded {
            param ([string] $Filter)

            if ([string]::IsNullOrWhiteSpace($Filter)) { return $true }

            # Attributes every Exchange recipient carries. A filter that only tests one of these
            # for presence selects the whole organization. Attributes outside this list are not
            # assumed to be universally populated, so "-ne $null" against one of those is treated
            # as a real restriction: CustomAttribute1 -ne $null selects a genuine subset.
            $universalAttributes = @('Alias', 'Name', 'DisplayName', 'DistinguishedName', 'Guid',
                'Identity', 'RecipientType', 'RecipientTypeDetails', 'PrimarySmtpAddress')

            # Strip negated clauses repeatedly so nested groups collapse from the inside out.
            $positive = $Filter
            $previous = ''
            while ($positive -ne $previous) {
                $previous = $positive
                $positive = $positive -replace '-not\s*\(\s*[^()]*\s*\)', ''
            }
            $positive = (($positive -replace '\s*-and\s*', ' ') -replace '[()]', ' ') -replace '\s+', ' '
            $positive = $positive.Trim()

            if ([string]::IsNullOrWhiteSpace($positive)) { return $true }

            # Exchange rewrites a recipient filter when it stores it, so the authored form and the
            # persisted form differ. "Alias -like '*'" is persisted as "Alias -ne $null", and the
            # persisted form is the only one this inspector ever reads back. Both are recognised.
            if ($positive -match "^\w+\s+-like\s+'\*'$") { return $true }
            if ($positive -match '^(\w+)\s+-ne\s+\$null$') { return ($universalAttributes -contains $Matches[1]) }

            return $false
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $unscopedCount = 0
        $effectivelyUnscopedCount = 0
        $overlapCount = 0

        foreach ($rbacRow in $rbacAssignments) {
            $conditions = [System.Collections.Generic.List[String]]::new()

            if (-not $rbacRow.IsScoped) {
                $unscopedCount++
                $conditions.Add('Assignment has no management scope and no administrative unit scope, so the application role applies to the whole organization')
            }

            # Breadth of the attached scope. An assignment that carries a scope whose filter still
            # matches every recipient is organization-wide in effect while presenting as scoped,
            # which is the harder of the two conditions to notice in a configuration review.
            $scopeBreadth = 'None. Assignment is organization-wide'
            if ($rbacRow.IsScoped) {
                if (@('CustomResourceScope', 'CustomRecipientWriteScope') -contains "$($rbacRow.ScopeType)") {
                    if ($global:SoteriaExoManagementScopes.Available) {
                        $scopeKey = "$($rbacRow.ScopeValue)".ToLower()
                        if ($global:SoteriaExoManagementScopes.Data.ContainsKey($scopeKey)) {
                            $scopeFilter = "$($global:SoteriaExoManagementScopes.Data[$scopeKey])"
                            if (Test-ScopeFilterIsUnbounded -Filter $scopeFilter) {
                                $effectivelyUnscopedCount++
                                $scopeBreadth = "Matches every recipient. Filter: $(if ([string]::IsNullOrWhiteSpace($scopeFilter)) { 'none recorded' } else { $scopeFilter })"
                                $conditions.Add('Assignment carries a management scope, but the scope filter matches every recipient, so the application role reaches the whole organization while appearing to be restricted')
                            }
                            else {
                                $scopeBreadth = "Restricted. Filter: $scopeFilter"
                            }
                        }
                        else {
                            $scopeBreadth = 'Could not be measured. The management scope named on the assignment was not returned by Get-ManagementScope'
                        }
                    }
                    else {
                        $scopeBreadth = "Could not be measured. Management scopes could not be read$(if ([string]::IsNullOrWhiteSpace($global:SoteriaExoManagementScopes.Error)) { '' } else { ": $($global:SoteriaExoManagementScopes.Error)" })"
                    }
                }
                else {
                    $scopeBreadth = "Not measured. $($rbacRow.ScopeType) resolves through an administrative unit or group rather than a management scope filter"
                }
            }

            $policyOverlap = 'None'
            $resolvedAppId = "$($rbacRow.ResolvedAppId)"
            if (-not [string]::IsNullOrWhiteSpace($resolvedAppId)) {
                $resolvedKey = $resolvedAppId.ToLower()
                if ($appIdsWithRestrictPolicy.ContainsKey($resolvedKey)) {
                    $governedOverlap = @($rbacRow.Permissions | Where-Object { $policyGovernedPermissions -contains $_ })
                    if ($governedOverlap.Count -gt 0) {
                        $overlapCount++
                        $policyOverlap = "RestrictAccess policy scoped to $($appIdsWithRestrictPolicy[$resolvedKey]) also governs $($governedOverlap -join ', ')"
                        $conditions.Add('Application is governed by both an Application Access Policy and this RBAC assignment for the same permission; the two scopes union rather than intersect and can grant wider access than either implies')
                    }
                    else {
                        $policyOverlap = "RestrictAccess policy present but it does not govern the permissions in this role"
                    }
                }
            }

            # Prefer the resolved display name in the heading. The raw assignee value is an object
            # ID, which identifies the assignment but not the application it governs.
            $assigneeLabel = if ([string]::IsNullOrWhiteSpace($rbacRow.ResolvedDisplayName)) { $rbacRow.AssigneeName } else { $rbacRow.ResolvedDisplayName }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($rbacRow.RoleName) assigned to $assigneeLabel"
                    Prop  = [PSCustomObject]@{
                        'ApplicationRole'    = $rbacRow.RoleName
                        'GrantedPermissions' = ($rbacRow.Permissions -join ', ')
                        'Application'        = $assigneeLabel
                        'AssigneeObjectId'   = $rbacRow.AssigneeName
                        'AppId'              = if ([string]::IsNullOrWhiteSpace($resolvedAppId)) { 'Could not be resolved to an AppId' } else { $resolvedAppId }
                        'ResourceScope'      = if ($rbacRow.IsScoped) { $rbacRow.Scope } else { 'None (organization-wide)' }
                        'ScopeBreadth'       = $scopeBreadth
                        'AccessPolicyOverlap' = $policyOverlap
                        'Conditions'         = if ($conditions.Count -eq 0) { 'None identified. Scoped assignment recorded for review against documented business need.' } else { ($conditions -join '; ') }
                    }
                    State = ''
                })
        }

        If ($rows.Count -eq 0) { Return $null }

        # Lead with the coverage gap where one exists, so the partial inventory below is read as
        # partial rather than as the complete set of assignments in the tenant.
        if ($null -ne $coverageRow) { $rows.Insert(0, $coverageRow) }

        # An unscoped assignment is an unambiguous organization-wide grant, so it outranks a scope
        # that turns out to be unbounded, which in turn outranks the overlap case: overlap widens
        # access only depending on how the two scopes relate, while the first two are wide outright.
        elseif ($effectivelyUnscopedCount -gt 0) { 'EffectivelyUnscopedRBACAssignment' }
        elseif ($overlapCount -gt 0) { 'AAPAndRBACOverlap' }
        else { 'ScopedAssignmentsOnly' }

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
        Return $null
    }
}

Return Inspect-ExchangeAppRBACScoping
