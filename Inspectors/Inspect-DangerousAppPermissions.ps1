$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-DangerousAppPermissions {
    Try {
        <# 
            API Permissions used by 'Midnight Blizzard' to compromise Microsoft the week of 1/12/2024
            '06b708a9-e830-4db3-a914-8e69da51d44f' = 'AppRoleAssignment.ReadWrite.All';
            '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8' = 'RoleManagement.ReadWrite.Directory';
        #>

        $permissionList = @{
            '06b708a9-e830-4db3-a914-8e69da51d44f' = 'AppRoleAssignment.ReadWrite.All';
            '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8' = 'RoleManagement.ReadWrite.Directory';
        }

        $registeredApps = [System.Collections.Generic.List[Object]]::new()
        Try {
            $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/applications")
        }
        Catch {
            If ($_.Exception.Message -match "(429)") {
                $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/applications")
            }
            Else {
                Return $_.Exception.Message
            }
        }
        if ($null -ne $query.Value) { $registeredApps.AddRange($query.Value) }
        Try {
            while ($null -ne $query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $registeredApps.AddRange($query.Value) }
            }
        }
        Catch {
            If ($_.Exception.Message -match "(429)") {
                while ($null -ne $query.'@odata.nextlink') {
                    $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                    if ($null -ne $query.Value) { $registeredApps.AddRange($query.Value) }
                }
            }
            Else {
                Return $_.Exception.Message
            }
        }

        $orgTenant = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization").value.id

        $consents = [System.Collections.Generic.List[Object]]::new()

        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=servicePrincipalType eq 'Application'&`$count=true")

        if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        }

        # Add Service Principals (Primarily external apps/Enterprise Applications)
        $filtered = @($servicePrincipals | Where-Object { (($_.publishedPermissionScopes.value -like "*AppRoleAssignment.ReadWrite.All*") -or ($_.publishedPermissionScopes.value -like "*RoleManagement.ReadWrite.Directory*")) })
        if ($filtered.Count -gt 0) { $consents.AddRange($filtered) }

        # Add Service Principals (Internal apps/Registered Applications)
        $filtered = @($registeredApps | Where-Object { ($_.requiredResourceAccess.resourceAccess.type -eq 'Role') -and (($_.requiredResourceAccess.resourceAccess.id -eq '06b708a9-e830-4db3-a914-8e69da51d44f') -or ($_.requiredResourceAccess.resourceAccess.id -eq '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8')) })
        if ($filtered.Count -gt 0) { $consents.AddRange($filtered) }

        $results = [System.Collections.Generic.List[Object]]::new()

        foreach ($consent in $consents) {
            $result = [PSCustomObject]@{
                Name                       = $consent.displayName
                AppID                      = $consent.appId
                'Application Source'       = ''
                Assignment                 = ''
                Publisher                  = ''
                'Application Owner Tenant' = ''
                'API Permissions'          = ''
            }

            If ($consent.requiredResourceAccess) {
                $result.'Application Source' = 'Internal'

                $permissions = $consent.requiredResourceAccess
                $appPermissions = [System.Collections.Generic.List[Object]]::new()

                $sp = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=appId eq '$($consent.appId)'").value

                foreach ($permission in $permissions) {
                    If ($permission.resourceAccess.type -eq 'Role') {
                        foreach ($id in (($permission.resourceAccess | Where-Object { $_.type -eq 'Role' }).id)) {
                            if ($permissionList.Get_Item($id)) {
                                $appPermissions.Add($permissionList.Get_Item($id))
                            }
                        }
                    }
                }

                $result.Publisher = $sp.publisherName
                $result.'Application Owner Tenant' = $sp.appOwnerOrganizationId
                $result.'API Permissions' = $appPermissions

                If ($sp.AppRoleAssignmentRequired -eq $true) {
                    $result.Assignment = $true
                }
                Else {
                    $result.Assignment = $false
                }
            }
            ElseIf ($consent.publishedPermissionScopes) {
                $result.'Application Source' = 'External'
                $result.'Application Owner Tenant' = $consent.appOwnerOrganizationId

                $permissions = $consent.publishedPermissionScopes | Where-Object { $_.type -eq 'Admin' }
                $appPermissions = [System.Collections.Generic.List[Object]]::new()

                foreach ($permission in $permissions) {
                    if ($permissionList.Get_Item($permission.id)) {
                        $appPermissions.Add($permissionList.Get_Item($permission.id))
                    }
                }

                $result.Publisher = $consent.publisherName
                $result.'API Permissions' = $appPermissions

                If ($consent.AppRoleAssignmentRequired -eq $true) {
                    $result.Assignment = $true
                }
                Else {
                    $result.Assignment = $false
                }
            }
            If ([string]::IsNullOrWhiteSpace($result.Publisher)) {
                $result.Publisher = 'None'
            }
            If ((-NOT [string]::IsNullOrWhiteSpace($result.'API Permissions'))) {
                $dangerousApp = [PSCustomObject]@{
                    Name  = $($result.Name)
                    Prop  = [PSCustomObject]@{
                        Publisher                  = $($result.Publisher)
                        'Application Source'       = $($result.'Application Source')
                        'Assignment Required'      = $($result.Assignment)
                        'Application Owner Tenant' = $($result.'Application Owner Tenant')
                        'Tenant-wide Permissions'  = $($result.'API Permissions')
                    }
                    State = ''
                }
                $results.Add($dangerousApp)
            }
        }

        If ($results.Count -ne 0) {
            $finding.AffectedObjects = $results | Sort-Object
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

Return Inspect-DangerousAppPermissions
