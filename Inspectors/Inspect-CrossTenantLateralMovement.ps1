$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-CrossTenantLateralMovement {
    $ctsLicensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

    # SOTERIA-VERIFIED 2026-10-19: this flag gates the Privileged Identity Management endpoints
    # below, and PIM is satisfied by EITHER Microsoft Entra ID P2 OR Microsoft Entra ID
    # Governance: "You need either Microsoft Entra ID Governance licenses or Microsoft Entra ID
    # P2 licenses to use PIM and all of its settings", and the ID Governance product requires
    # only a prerequisite containing AAD_PREMIUM or AAD_PREMIUM_P2.
    #   https://learn.microsoft.com/en-us/entra/id-governance/licensing-fundamentals
    # Comparing AAD_PREMIUM_P2 with -eq skipped the PIM path in a tenant on Entra ID P1 plus ID
    # Governance, which has PIM, so eligible role assignments went unreported. Resolved before
    # any Graph call, at no cost: the catalog is read once per run.
    $p2 = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalogCached)

    If (-not $ctsLicensed) {
        $finding.AffectedObjects.Add([PSCustomObject]@{
                Name  = 'Licensing - Attack Paths Through Cross Tenant Synchronization Found'
                Prop  = [PSCustomObject]@{
                    'Status'          = 'Unlicensed'
                    'RequiredLicense' = 'Microsoft Entra ID P1'
                    'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable this capability.'
                }
                State = ''
            })
        Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
        Return $finding
    }

    If ($ctsLicensed) {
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
                                    'Member ID'           = if ([string]::IsNullOrWhiteSpace($object.userPrincipalName)) { $object.id } else { $object.userPrincipalName }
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

    If (@($finding.AffectedObjects).Count -gt 0) {
        Return $finding
    }
}

Return Inspect-CrossTenantLateralMovement
