$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AADGroups {
    Try {

        $isLicensed = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value.ServicePlans | Where-Object { $_.ServicePlanName -eq 'AAD_PREMIUM_P2' }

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
                ($group.assignedLicenses.disabledPlans | ForEach-Object {
                    $plan = $licenses.Values.servicePlans | Where-Object { $_.servicePlanId -eq $_ }
                    $plan.servicePlanName
                }) -join ','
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
                IsOnPremise      = $group.onPremisesSyncEnabled
                LicenseError     = $hasLicenseError
            }

            $message = [PSCustomObject]@{
                Name  = $result.Name
                Prop  = [PSCustomObject]@{
                    'Group ID'       = $result.Id
                    GroupType        = $result.GroupType
                    MembershipType   = $result.MembershipType
                    AssignedLicenses = $result.AssignedLicenses -join ','
                    DisabledFeatures = $result.DisabledFeatures
                    IsRoleAssignable = $result.IsRoleAssignable
                    AssignedRoles    = $result.AssignedRoles -join ','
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
                'Groups Assigned Licenses'               = ($allGroups | Where-Object { $_.Prop.AssignedLicenses }).Count
                'Number of Groups with Licensing Errors' = $licenseErrorGroups.Count
                'Role-Assignable Groups'                 = ($allGroups | Where-Object { $_.Prop.IsRoleAssignable }).Count
                'Groups Assigned Roles'                  = ($allGroups | Where-Object { $_.Prop.IsRoleAssignable -and $_.Prop.AssignedRoles }).Count
                'On-Premise Synchronized Groups'         = ($allGroups | Where-Object { $_.Prop.IsOnPremise }).Count
            }
            State = ''
        }

        $finding.AffectedObjects.Add($metrics)

        foreach ($group in $allGroups) {
            $finding.AffectedObjects.Add($group)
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

Return Inspect-AADGroups
