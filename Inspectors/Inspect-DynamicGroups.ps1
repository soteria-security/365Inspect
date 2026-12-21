$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-DynamicGroups {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = "Acquire $('Microsoft Entra ID P1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }
        $dynamicGroups = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups?`$filter=groupTypes/any(i:i eq 'DynamicMembership')")
        if ($null -ne $query.Value) { $dynamicGroups.AddRange($query.Value) }

        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            if ($null -ne $query.Value) { $dynamicGroups.AddRange($query.Value) }
        }

        #$licensedGroups = @()
        #$roleAssigned = @()
        $allDynamicGroups = [System.Collections.Generic.List[Object]]::new()
        $licenses = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedskus").value
        $licenseErrorGroups = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups?`$filter=hasMembersWithLicenseErrors+eq+true").Value

        Foreach ($group in $dynamicGroups) {
            $licensedGroup = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$($group.id)?`$select=id,displayname,assignedLicenses") | Where-Object { $null -ne $_.assignedLicenses }
            $roleAssigned = $group | Where-Object { $_.isAssignableToRole -eq $true }

            If ($licenseErrorGroups.id -contains $group.id) {
                $hasLicenseError = $true
            }
            Else {
                $hasLicenseError = $false
            }

            $result = [PSCustomObject]@{
                Name             = $group.displayName
                Id               = $group.id
                MembershipRule   = ($dynamicGroups | Where-Object { $_.id -eq $group.id }).membershipRule
                AssignedLicenses = $null
                DisabledFeatures = $null
                IsRoleAssignable = $null
                AssignedRoles    = $null
                LicenseError     = $hasLicenseError
            }

            If ($licensedGroup) {
                ForEach ($license in $licensedGroup.assignedLicenses) {
                    $result.AssignedLicenses += ($licenses | Where-Object { $_.skuid -eq $license.skuid }).skuPartNumber
                    $result.DisabledFeatures += foreach ($plan in $license.disabledPlans) { ($licenses | Where-Object { $_.servicePlans.servicePlanId -eq $plan } |  Select-Object @{n = 'feature'; e = { ($_.servicePlans | Where-Object { $_.servicePlanId -eq $plan }).servicePlanName } }).feature }
                }
            }

            If ($roleAssigned) {
                $result.IsRoleAssignable = $true
                $roles = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignments?`$filter=principalId eq '$($roleAssigned.id)'").Value.roleDefinitionId
                $result.AssignedRoles += foreach ($role in $roles) {
                    ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryroles?`$filter=roleTemplateId eq '$role'").value.displayName)
                }                    
            }

            $allDynamicGroups.Add($result)
        }

        $allDynamicGroups | ConvertTo-Json -Depth 10 | Out-File (Join-Path $global:deliverables_path 'AADDynamicGroupDetails.json')

        $stats = [System.Collections.Generic.List[Object]]::new()

        $stats.Add("Total Dynamic Groups: $(($allDynamicGroups).Count)")
        $stats.Add("Dynamic Groups Assigned Licenses: $((($allDynamicGroups | Where-Object {($_.AssignedLicenses | Measure-Object).Count -gt 0}) | Measure-Object).Count)")
        $stats.Add("Role-Assignable Dynamic Groups: $(($allDynamicGroups | Where-Object {$_.IsRoleAssignable -eq $true}).Count)")
        $stats.Add("Dynamic Groups Assigned Roles: $(($allDynamicGroups | Where-Object {($_.IsRoleAssignable -eq $true) -and (($_.AssignedRoles | Measure-Object).Count -gt 0)}).Count)")
        $stats.Add("Number of Dynamic Groups with Licensing Errors: $(($licenseErrorGroups | Measure-Object).Count)")
        $stats.Add("See supplemental document Client Deliverables\AADDynamicGroupDetails.json for additional details.")

        $finding.AffectedObjects = $stats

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

Return Inspect-DynamicGroups
