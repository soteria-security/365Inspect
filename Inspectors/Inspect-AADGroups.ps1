$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-AADGroups {
    Try {

        # SOTERIA-VERIFIED 2026-10-19: this flag gates the Privileged Identity Management endpoints
        # below, and PIM is satisfied by EITHER Microsoft Entra ID P2 OR Microsoft Entra ID
        # Governance: "You need either Microsoft Entra ID Governance licenses or Microsoft Entra ID
        # P2 licenses to use PIM and all of its settings", and the ID Governance product requires
        # only a prerequisite containing AAD_PREMIUM or AAD_PREMIUM_P2.
        #   https://learn.microsoft.com/en-us/entra/id-governance/licensing-fundamentals
        # Comparing AAD_PREMIUM_P2 with -eq skipped the PIM path in a tenant on Entra ID P1 plus ID
        # Governance, which has PIM, so eligible role assignments went unreported. Resolved before
        # any Graph call, at no cost: the catalog is read once per run.
        $isLicensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalogCached)

        $groupsList = [System.Collections.Generic.List[Object]]::new()
        $allGroups = [System.Collections.Generic.List[Object]]::new()

        $queryUri = "https://$global:graphURI/beta/groups?`$select=id,displayName,groupTypes,mailEnabled,securityEnabled,isAssignableToRole,onPremisesSyncEnabled,assignedLicenses"
        $query = Invoke-GraphRequest -Method GET -Uri $queryUri
        if ($null -ne $query.Value) { $groupsList.AddRange($query.Value) }

        while ($null -ne $query.'@odata.nextLink') {
            $query = Invoke-GraphRequest -Method GET -Uri $query.'@odata.nextLink'
            if ($null -ne $query.Value) { $groupsList.AddRange($query.Value) }
        }

        $licenses = @{}
        (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value | ForEach-Object {
            $licenses[$_.skuId] = $_
        }

        $licenseErrorGroups = @{}
        (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups?`$filter=hasMembersWithLicenseErrors+eq+true").Value | ForEach-Object {
            $licenseErrorGroups[$_.id] = $true
        }

        foreach ($group in $groupsList) {
            $grpType = switch ($group.groupTypes, $group.mailEnabled, $group.securityEnabled) {
                { $group.groupTypes -eq 'Unified' } { 'Unified'; break }
                { $group.groupTypes -eq 'DynamicMembership' } { 'DynamicMembership'; break }
                { ($group.groupTypes.Length -eq 0) -and !$group.mailEnabled -and $group.securityEnabled } { 'Security'; break }
                { ($group.groupTypes.Length -eq 0) -and $group.mailEnabled -and $group.securityEnabled } { 'Mail-enabled Security'; break }
                { ($group.groupTypes.Length -eq 0) -and $group.mailEnabled -and !$group.securityEnabled } { 'Distribution'; break }
                default { $null }
            }

            $membershipType = if ($group.groupTypes -eq 'DynamicMembership') { 'Dynamic' } else { 'Static' }
            $hasLicenseError = [bool]$licenseErrorGroups[$group.id]
            $isRoleAssignable = $group.isAssignableToRole -eq $true

            $assignedLicenses = if ($group.assignedLicenses) {
                $group.assignedLicenses | ForEach-Object { $licenses[$_.skuId].skuPartNumber }
            }
            $disabledFeatures = if ($group.assignedLicenses) {
                (@($group.assignedLicenses.disabledPlans) | ForEach-Object {
                    $planId = $_
                    $plan = $licenses.Values.servicePlans | Where-Object { $_.servicePlanId -eq $planId }
                    $plan.servicePlanName
                } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ', '
            }

            $assignedRoles = if ($isRoleAssignable) {
                $roles = @()
        
                $perm = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignments?`$filter=principalId eq '$($group.id)'" -ErrorAction Stop).Value.roleDefinitionId

                If ($isLicensed) {
                    $eligible = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleEligibilityScheduleInstances?`$filter=principalId eq '$($group.id)'").Value.roleDefinitionId
                }

                If ($perm) {
                    $roles += $perm
                }
                ElseIf ($eligible) {
                    $roles += $eligible
                }
        
                $roles | ForEach-Object {
                    (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryroles?`$filter=roleTemplateId eq '$_'" -ErrorAction Stop).Value.displayName
                }
            }

            $result = [PSCustomObject]@{
                Name             = $group.displayName
                Id               = $group.id
                GroupType        = $grpType
                MembershipType   = $membershipType
                AssignedLicenses = $assignedLicenses
                DisabledFeatures = $disabledFeatures
                IsRoleAssignable = $isRoleAssignable
                AssignedRoles    = $assignedRoles
                IsOnPremise      = $group.onPremisesSyncEnabled -eq $true
                LicenseError     = $hasLicenseError
            }

            $assignedLicensesText = (@($result.AssignedLicenses) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ', '
            $assignedRolesText = (@($result.AssignedRoles) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ', '

            $message = [PSCustomObject]@{
                Name  = $result.Name
                Prop  = [PSCustomObject]@{
                    'Group ID'       = $result.Id
                    GroupType        = $result.GroupType
                    MembershipType   = $result.MembershipType
                    AssignedLicenses = if ([string]::IsNullOrWhiteSpace($assignedLicensesText)) { 'None' } else { $assignedLicensesText }
                    DisabledFeatures = if ([string]::IsNullOrWhiteSpace($result.DisabledFeatures)) { 'None' } else { $result.DisabledFeatures }
                    IsRoleAssignable = $result.IsRoleAssignable
                    AssignedRoles    = if ([string]::IsNullOrWhiteSpace($assignedRolesText)) { 'None' } else { $assignedRolesText }
                    IsOnPremise      = $result.IsOnPremise
                    LicenseError     = $result.LicenseError
                }
                State = ''
            }

            $allGroups.Add($message)
        }
        
        $metrics = [PSCustomObject]@{
            Name  = "Group Metrics"
            Prop  = [PSCustomObject]@{
                'Total Groups'                           = $allGroups.Count
                'Unified Groups'                         = ($allGroups | Where-Object { $_.Prop.GroupType -eq 'Unified' }).Count
                'Security Groups'                        = ($allGroups | Where-Object { $_.Prop.GroupType -eq 'Security' }).Count
                'Mail-enabled Security Groups'           = ($allGroups | Where-Object { $_.Prop.GroupType -eq 'Mail-enabled Security' }).Count
                'Distribution Groups'                    = ($allGroups | Where-Object { $_.Prop.GroupType -eq 'Distribution' }).Count
                'Dynamic Membership Groups'              = ($allGroups | Where-Object { $_.Prop.GroupType -eq 'DynamicMembership' }).Count
                'Groups Assigned Licenses'               = ($allGroups | Where-Object { $_.Prop.AssignedLicenses -ne 'None' }).Count
                'Number of Groups with Licensing Errors' = $licenseErrorGroups.Count
                'Role-Assignable Groups'                 = ($allGroups | Where-Object { $_.Prop.IsRoleAssignable }).Count
                'Groups Assigned Roles'                  = ($allGroups | Where-Object { $_.Prop.IsRoleAssignable -and $_.Prop.AssignedRoles -ne 'None' }).Count
                'On-Premise Synchronized Groups'         = ($allGroups | Where-Object { $_.Prop.IsOnPremise }).Count
            }
            State = ''
        }

        $finding.AffectedObjects.Add($metrics)

        foreach ($group in $allGroups) {
            $finding.AffectedObjects.Add($group)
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

Return Inspect-AADGroups
