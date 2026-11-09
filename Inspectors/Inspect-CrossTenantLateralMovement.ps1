$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-CrossTenantLateralMovement {
    $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

    If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*") {
        $scopedPermissions = @('microsoft.directory/crossTenantAccessPolicy/partners/identitySynchronization/basic/update', 'microsoft.directory/crossTenantAccessPolicy/partners/create')

        $roleAssignments = [System.Collections.Generic.List[Object]]::new()

        $roles = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleDefinitions").Value

        Foreach ($role in $roles) {
            Foreach ($scopedPermission in $scopedPermissions) {
                $matched = $role.rolePermissions.allowedResourceActions | Where-Object { $_ -eq $scopedPermission }
                If ($matched) {
                    $assignments = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignments").Value | Where-Object { $_.roleDefinitionId -eq $role.id }

                    foreach ($assignment in $assignments) {
                        $objects = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($assignment.principalId)")

                        $results = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($object in $objects) {
                            $result = [PSCustomObject]@{
                                Name  = $object.displayName
                                Prop  = [pscustomobject]@{
                                    'Member Type'         = (($object.'@odata.type') -split ('graph.'))[1]
                                    'Member ID'           = $object.userPrincipalName
                                    'Directory Role Name' = $role.displayName
                                }
                                State = ''
                            }
                            $results.Add($result)
                        }

                        if ($results.Count -gt 0) { $roleAssignments.AddRange($results) }
                    }
                }
            }
        }

        $finding.AffectedObjects = $roleAssignments

        $roleAssignments | Select-Object Name, @{n = 'Member Type'; e = { $_.Prop.'Member Type' } }, @{n = 'Member ID'; e = { $_.Prop.'Member ID' } }, @{n = 'Directory Role Name'; e = { $_.Prop.'Directory Role Name' } } | Export-Excel -Path (Join-Path $path 'Cross_Tenant_Attack_Paths.xlsx') -AutoSize -AutoFilter -TableStyle Medium16
    }

    If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
        Return $finding
    }
}

Return Inspect-CrossTenantLateralMovement
