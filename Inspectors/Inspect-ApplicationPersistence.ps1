$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-ApplicationPersistence {
    Try {
        $permissionList = @{
            '7427e0e9-2fba-42fe-b0c0-848c9e6a8182' = 'offline_access';
            '9769c687-087d-48ac-9cb3-c37dde652038' = 'EWS.AccessAsUser.All';
            'bdfbf15f-ee85-4955-8675-146e8e5296b5' = 'Application.ReadWrite.All';
            '84bccea3-f856-4a8a-967b-dbe0a3d53a64' = 'AppRoleAssignment.ReadWrite.All';
            '0e263e50-5827-48a4-b97c-d940288653c7' = 'Directory.AccessAsUser.All';
            'df85f4d6-205c-4ac5-a5ea-6bf408dba283' = 'File.Read.All';
            'e383f46e-2787-4529-855e-0e479a3ffac0' = 'Mail.Send';
            '024d486e-b451-40bb-833d-3e66d98c5c73' = 'Mail.ReadWrite'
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

        while ($null -ne $query.'@odata.nextlink') {
            Try {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $registeredApps.AddRange($query.Value) }
            }
            Catch {
                If ($_.Exception.Message -match "(429)") {
                    $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                    if ($null -ne $query.Value) { $registeredApps.AddRange($query.Value) }
                }
                Else {
                    Return $_.Exception.Message
                }
            }
        }

        $servicePrincipals = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=servicePrincipalType eq 'Application'&`$count=true")

        if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }

        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
        }

        # Per-scope type filter: 'User' scopes are per-user consentable ("Per User Permissions"),
        # 'Admin' scopes require tenant-wide admin consent. Empty scope values are excluded so
        # joins never emit dangling commas; a blank result means no matching scopes of that type.
        $consents = @($servicePrincipals | Where-Object { (($_.publishedPermissionScopes.value -like "*offline_access*") -or ($_.publishedPermissionScopes.value -like "*EWS.AccessAsUser.All*")) } | Select-Object @{n = 'displayName'; e = { $_.displayName } }, @{n = 'publisherName'; e = { $_.publisherName } }, @{n = 'Delegated Permissions'; e = { @($_.publishedPermissionScopes | Where-Object { ($_.type -eq 'User') -and (($_.value -like "*EWS.AccessAsUser.All*") -or ($_.value -like "*offline_access*")) } | ForEach-Object { $_.value } | Where-Object { $_ }) -join ', ' } }, @{n = 'API Permissions'; e = { @($_.publishedPermissionScopes | Where-Object { ($_.type -eq 'Admin') -and (($_.value -like "*EWS.AccessAsUser.All*") -or ($_.value -like "*offline_access*")) } | ForEach-Object { $_.value } | Where-Object { $_ }) -join ', ' } })

        $results = [System.Collections.Generic.List[Object]]::new()

        foreach ($consent in $consents) {
            $result = [PSCustomObject]@{
                'Application Name'      = $consent.displayName
                Publisher               = $consent.publisherName
                'Delegated Permissions' = $consent.'Delegated Permissions'
                'API Permissions'       = $consent.'API Permissions'
            }

            If ([string]::IsNullOrWhiteSpace($result.Publisher)) {
                $result.Publisher = 'None'
            }
            If ((-NOT [string]::IsNullOrWhiteSpace($result.'Delegated Permissions')) -and (-NOT [string]::IsNullOrWhiteSpace($result.'API Permissions'))) {
                $message = [PSCustomObject]@{
                    Name  = $result.'Application Name'
                    Prop  = [PSCustomObject]@{
                        Publisher                 = $($result.Publisher)
                        'Per User Permissions'    = $($result.'Delegated Permissions')
                        'Tenant-wide Permissions' = $($result.'API Permissions')
                    }
                    State = ''
                }
                
                $results.Add($message)
            }
            ElseIf ((-NOT [string]::IsNullOrWhiteSpace($result.'Delegated Permissions')) -and ([string]::IsNullOrWhiteSpace($result.'API Permissions'))) {
                $message = [PSCustomObject]@{
                    Name  = $result.'Application Name'
                    Prop  = [PSCustomObject]@{
                        Publisher                 = $($result.Publisher)
                        'Per User Permissions'    = $($result.'Delegated Permissions')
                        'Tenant-wide Permissions' = $($result.'API Permissions')
                    }
                    State = ''
                }
                
                $results.Add($message)
            }
            ElseIf (([string]::IsNullOrWhiteSpace($result.'Delegated Permissions')) -and (-NOT [string]::IsNullOrWhiteSpace($result.'API Permissions'))) {
                $message = [PSCustomObject]@{
                    Name  = $result.'Application Name'
                    Prop  = [PSCustomObject]@{
                        Publisher                 = $($result.Publisher)
                        'Per User Permissions'    = $($result.'Delegated Permissions')
                        'Tenant-wide Permissions' = $($result.'API Permissions')
                    }
                    State = ''
                }
                
                $results.Add($message)
            }
        }

        foreach ($app in $registeredApps) {
            $permissions = $app.requiredResourceAccess

            $delegatedPermissions = [System.Collections.Generic.List[Object]]::new()
            $appPermissions = [System.Collections.Generic.List[Object]]::new()

            foreach ($permission in $permissions) {
                If ($permission.resourceAccess.type -eq 'Scope') {
                    foreach ($id in (($permission.resourceAccess | Where-Object { $_.type -eq 'Scope' }).id)) {
                        $delegatedPermissions.Add($permissionList.Get_Item($id))
                    }
                }
                ElseIf ($permission.resourceAccess.type -eq 'Role') {
                    foreach ($id in (($permission.resourceAccess | Where-Object { $_.type -eq 'Role' }).id)) {
                        $filteredPermissions = (((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=appid eq '$($permission.resourceAppId)'").value.approles | Where-Object { $_.Id -eq $id }) | Where-Object { ($_.value -like "*EWS.AccessAsUser.All*") -or ($_.value -like "*offline_access*") }).value -join ','
                        $appPermissions.Add($filteredPermissions.Trim(','))
                    }
                }
            }

            $result = [PSCustomObject]@{
                'Application Name'      = $app.DisplayName
                Publisher               = $app.verifiedPublisher.displayName
                'Delegated Permissions' = $delegatedPermissions
                'API Permissions'       = $appPermissions
            }

            If ([string]::IsNullOrWhiteSpace($result.Publisher)) {
                $result.Publisher = 'None'
            }
            If ((-NOT [string]::IsNullOrWhiteSpace($result.'Delegated Permissions')) -and (-NOT [string]::IsNullOrWhiteSpace($result.'API Permissions'))) {
                $message = [PSCustomObject]@{
                    Name  = $result.'Application Name'
                    Prop  = [PSCustomObject]@{
                        Publisher                 = $($result.Publisher)
                        'Per User Permissions'    = $($result.'Delegated Permissions')
                        'Tenant-wide Permissions' = $($result.'API Permissions')
                    }
                    State = ''
                }
                
                $results.Add($message)
            }
            ElseIf ((-NOT [string]::IsNullOrWhiteSpace($result.'Delegated Permissions')) -and ([string]::IsNullOrWhiteSpace($result.'API Permissions'))) {
                $message = [PSCustomObject]@{
                    Name  = $result.'Application Name'
                    Prop  = [PSCustomObject]@{
                        Publisher                 = $($result.Publisher)
                        'Per User Permissions'    = $($result.'Delegated Permissions')
                        'Tenant-wide Permissions' = $($result.'API Permissions')
                    }
                    State = ''
                }
                
                $results.Add($message)
            }
            ElseIf (([string]::IsNullOrWhiteSpace($result.'Delegated Permissions')) -and (-NOT [string]::IsNullOrWhiteSpace($result.'API Permissions'))) {
                $message = [PSCustomObject]@{
                    Name  = $result.'Application Name'
                    Prop  = [PSCustomObject]@{
                        Publisher                 = $($result.Publisher)
                        'Per User Permissions'    = $($result.'Delegated Permissions')
                        'Tenant-wide Permissions' = $($result.'API Permissions')
                    }
                    State = ''
                }
                
                $results.Add($message)
            }
        }

        If ($results) {
            $finding.AffectedObjects = $results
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

Return Inspect-ApplicationPersistence
