$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-GrantedAppRoleAssignments {
    Try {
        # Risk-tier classification for Microsoft Graph application permissions.
        # Reference: https://learn.microsoft.com/en-us/graph/permissions-reference
        $criticalPermissions = @(
            'RoleManagement.ReadWrite.Directory',
            'AppRoleAssignment.ReadWrite.All',
            'Application.ReadWrite.All',
            'Application.ReadWrite.OwnedBy',
            'Directory.ReadWrite.All',
            'Mail.ReadWrite',
            'Mail.Send',
            'MailboxSettings.ReadWrite',
            'Files.ReadWrite.All',
            'Sites.FullControl.All',
            'Sites.ReadWrite.All',
            'Sites.Manage.All',
            'User.ReadWrite.All',
            'Group.ReadWrite.All',
            'GroupMember.ReadWrite.All',
            'Domain.ReadWrite.All',
            'Policy.ReadWrite.ConditionalAccess',
            'Policy.ReadWrite.AuthenticationMethod',
            'PrivilegedAccess.ReadWrite.AzureAD',
            'DeviceManagementConfiguration.ReadWrite.All',
            'DeviceManagementRBAC.ReadWrite.All'
        )

        $highPermissions = @(
            'Mail.Read',
            'Mail.ReadBasic.All',
            'Files.Read.All',
            'Sites.Read.All',
            'User.Read.All',
            'Directory.Read.All',
            'Group.Read.All',
            'GroupMember.Read.All',
            'Calendars.ReadWrite',
            'Calendars.Read',
            'Contacts.ReadWrite',
            'Contacts.Read',
            'Chat.Read.All',
            'ChatMessage.Read.All',
            'ChannelMessage.Read.All',
            'AuditLog.Read.All',
            'IdentityRiskyUser.Read.All',
            'IdentityRiskEvent.Read.All',
            'SecurityEvents.Read.All',
            'Policy.Read.All',
            'Application.Read.All',
            'Device.Read.All',
            'EWS.AccessAsApp',
            'full_access_as_app',
            'offline_access'
        )

        $mediumPermissions = @(
            'Reports.Read.All',
            'Organization.Read.All',
            'TeamsActivity.Read.All',
            'OnlineMeetings.Read.All',
            'CallRecords.Read.All',
            'Notes.Read.All',
            'Tasks.Read.All',
            'Place.Read.All'
        )

        # Known Microsoft first-party owner tenants - same allowlist used by other inspectors
        # in this repo (Inspect-AppsUnverifiedPublishers, Inspect-SpoofedApplications,
        # Inspect-KnownMaliciousApplications) - extended with Microsoft Accounts tenant.
        $microsoftOwnerTenants = @(
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
            '72f988bf-86f1-41af-91ab-2d7cd011db47',
            '9188040d-6c67-4c5b-b112-36a304b66dad'
        )

        # 1. Page through all application-type service principals.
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

        # 2. Resource-SP appRoles cache. Most grants resolve against Microsoft Graph,
        #    so caching by resourceId avoids thousands of redundant lookups.
        $resourceCache = @{}

        # Pre-warm the cache with Microsoft Graph (appId 00000003-0000-0000-c000-000000000000)
        # so the first SP iterated doesn't pay the lookup cost alone.
        $errorMark = $Error.Count
        Try {
            $graphSp = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,displayName,appRoles").Value | Select-Object -First 1
            if ($null -ne $graphSp) {
                $resourceCache[$graphSp.id] = @{
                    DisplayName = $graphSp.displayName
                    Roles       = @{}
                }
                foreach ($role in $graphSp.appRoles) {
                    $resourceCache[$graphSp.id].Roles[$role.id] = $role.value
                }
            }
        }
        Catch {
            # Non-fatal - cache will be populated on demand below
            Write-Warning "Inspect-GrantedAppRoleAssignments: Invoke-GraphRequest failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        # 3. For each SP, enumerate granted appRoleAssignments and classify.
        foreach ($sp in $servicePrincipals) {
            # Skip first-party Microsoft SPs by owner tenant.
            if ($microsoftOwnerTenants -contains $sp.appOwnerOrganizationId) {
                continue
            }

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

            $criticalGranted = [System.Collections.Generic.List[String]]::new()
            $highGranted = [System.Collections.Generic.List[String]]::new()
            $mediumGranted = [System.Collections.Generic.List[String]]::new()

            foreach ($assignment in $assignments) {
                $resourceId = $assignment.resourceId
                $appRoleId = $assignment.appRoleId

                # Populate cache entry for this resource if missing.
                if (-not $resourceCache.ContainsKey($resourceId)) {
                    $errorMark2 = $Error.Count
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
                        While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                    }
                }

                $permissionName = $resourceCache[$resourceId].Roles[$appRoleId]
                if ([string]::IsNullOrEmpty($permissionName)) {
                    # Couldn't resolve - record the GUID for human investigation.
                    $permissionName = "UNRESOLVED:$appRoleId"
                }

                $resourceName = $resourceCache[$resourceId].DisplayName
                $display = if ($resourceName -eq 'Microsoft Graph') { $permissionName } else { "$resourceName/$permissionName" }

                if ($criticalPermissions -contains $permissionName) {
                    $criticalGranted.Add($display)
                }
                elseif ($highPermissions -contains $permissionName) {
                    $highGranted.Add($display)
                }
                elseif ($mediumPermissions -contains $permissionName) {
                    $mediumGranted.Add($display)
                }
            }

            if ($criticalGranted.Count -eq 0 -and $highGranted.Count -eq 0 -and $mediumGranted.Count -eq 0) {
                continue
            }

            # Only Critical or High grants generate a finding row; Medium is informational
            # and only reported if the SP also has a Critical/High grant alongside.
            if ($criticalGranted.Count -eq 0 -and $highGranted.Count -eq 0) {
                continue
            }

            $row = [PSCustomObject]@{
                Name  = $sp.displayName
                Prop  = [PSCustomObject]@{
                    'AppId'                = $sp.appId
                    'Publisher'            = if ([string]::IsNullOrEmpty($sp.publisherName)) { 'None' } else { $sp.publisherName }
                    'AppOwnerTenant'       = if ([string]::IsNullOrEmpty($sp.appOwnerOrganizationId)) { 'Unknown' } else { $sp.appOwnerOrganizationId }
                    'VerifiedPublisher'    = if ($null -ne $sp.verifiedPublisher.verifiedPublisherId) { 'Yes' } else { 'No' }
                    'CriticalPermissions'  = if ($criticalGranted.Count -eq 0) { 'None' } else { ($criticalGranted -join ', ') }
                    'HighPermissions'      = if ($highGranted.Count -eq 0) { 'None' } else { ($highGranted -join ', ') }
                    'MediumPermissions'    = if ($mediumGranted.Count -eq 0) { 'None' } else { ($mediumGranted -join ', ') }
                }
                State = ''
            }

            $rows.Add($row)

            # Supplemental flat CSV export - same pattern as Inspect-AppOAuthPermissionGrants.
            [PSCustomObject]@{
                'Application Name'    = $sp.displayName
                'AppId'               = $sp.appId
                'Publisher'           = $row.Prop.Publisher
                'AppOwnerTenant'      = $row.Prop.AppOwnerTenant
                'VerifiedPublisher'   = $row.Prop.VerifiedPublisher
                'CriticalPermissions' = $row.Prop.CriticalPermissions
                'HighPermissions'     = $row.Prop.HighPermissions
                'MediumPermissions'   = $row.Prop.MediumPermissions
            } | Export-Csv (Join-Path $path 'Granted_AppRole_Assignments.csv') -NoTypeInformation -Append
        }

        if ($rows.Count -gt 0) {
            $hasCritical = $rows | Where-Object { $_.Prop.CriticalPermissions -ne 'None' }
            $finding.AffectedObjects = $rows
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

Return Inspect-GrantedAppRoleAssignments
