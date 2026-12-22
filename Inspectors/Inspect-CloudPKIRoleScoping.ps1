$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKIRoleScoping {
    Try {
        # SOTERIA-VERIFIED 2026-10-21: the Intune service rejects a deviceManagement read on a
        # tenant with no Intune entitlement, and the refusal arrives as a Graph 401 wrapping an
        # Intune "Forbidden" body carrying no licence wording, so Test-LicenseBlockedError cannot
        # classify it and the inspector surfaced as Errored and dropped out of the score. The
        # catalogue answers the licensing question before the call, which a 401 cannot: widening
        # the classifier instead would mask a genuine missing permission.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Cloud PKI' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Cloud PKI'
                        'Recommendation'  = "Acquire $('Microsoft Cloud PKI') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Cloud PKI'
            Return $finding
        }

        $pki = Get-CloudPkiAuthorities

        If ($pki.State -eq 'Unlicensed') {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Cloud PKI'
                        'GraphResponse'   = (Get-CloudPkiValueOrDefault -Value $pki.Detail)
                        'Recommendation'  = 'Acquire Microsoft Intune Suite or the standalone Microsoft Cloud PKI add-on, then re-run this inspector.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Cloud PKI'
            Return $finding
        }

        If ($pki.State -ne 'Present') { Return $null }

        $graphRoot = Get-CloudPkiGraphRoot
        $cloudPkiActionPattern = '(?i)(cloudpki|cloudcertification|certificationauthority)'
        $privilegedActionPattern = '(?i)(create|revoke|delete|disable|enable|update|assign)'

        $discoveredOperations = @()
        $errorMark = $Error.Count
        Try {
            $discoveredOperations = @(Invoke-CloudPkiGraphGet -Uri "https://$graphRoot/beta/deviceManagement/resourceOperations" |
                Where-Object { "$($_.resourceName) $($_.actionName) $($_.id)" -match $cloudPkiActionPattern } |
                ForEach-Object { "$($_.id)" } | Sort-Object -Unique)
        }
        Catch {
            Write-Verbose "Inspect-CloudPKIRoleScoping: resourceOperations enumeration unavailable; role definitions remain the primary evidence."
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $roleDefinitions = @(Invoke-CloudPkiGraphGet -Uri "https://$graphRoot/beta/deviceManagement/roleDefinitions")

        $directoryCache = @{}
        Function Resolve-CloudPkiPrincipal {
            param([string] $Id)

            If ([string]::IsNullOrWhiteSpace($Id)) { Return $null }
            If ($directoryCache.ContainsKey($Id)) { Return $directoryCache[$Id] }
            Try {
                $object = Invoke-MgGraphRequest -Method GET -Uri "https://$graphRoot/beta/directoryObjects/$Id"
                $directoryCache[$Id] = $object
                Return $object
            }
            Catch {
                Write-Verbose "Inspect-CloudPKIRoleScoping: directory object $Id could not be resolved."
                $directoryCache[$Id] = $null
                Return $null
            }
        }

        $assignmentRows = [System.Collections.Generic.List[object]]::new()
        $sawUnscopedPrivileged = $false
        $sawAnyCloudPkiRole = $false

        ForEach ($roleDefinition in $roleDefinitions) {
            $allowed = [System.Collections.Generic.List[string]]::new()
            ForEach ($permission in @($roleDefinition.rolePermissions)) {
                ForEach ($resourceAction in @($permission.resourceActions)) {
                    ForEach ($action in @($resourceAction.allowedResourceActions)) { $allowed.Add("$action") | Out-Null }
                }
            }

            $cloudPkiActions = @($allowed | Where-Object { $_ -match $cloudPkiActionPattern } | Sort-Object -Unique)
            If ($cloudPkiActions.Count -eq 0) { Continue }
            $sawAnyCloudPkiRole = $true

            $privilegedActions = @($cloudPkiActions | Where-Object { $_ -match $privilegedActionPattern })

            $childAssignments = @()
            $errorMark2 = $Error.Count
            Try {
                $childAssignments = @(Invoke-CloudPkiGraphGet -Uri "https://$graphRoot/beta/deviceManagement/roleDefinitions/$($roleDefinition.id)/roleAssignments")
            }
            Catch {
                Write-Verbose "Inspect-CloudPKIRoleScoping: assignments for role $($roleDefinition.id) could not be listed."
                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
            }

            If ($childAssignments.Count -eq 0) {
                $assignmentRows.Add([PSCustomObject]@{
                        Name  = "$($roleDefinition.displayName) (no assignments)"
                        Prop  = [PSCustomObject]@{
                            'ObjectClass'            = 'Intune Custom Role'
                            'RoleDefinitionId'       = (Get-CloudPkiValueOrDefault -Value $roleDefinition.id)
                            'IsBuiltIn'              = (Get-CloudPkiValueOrDefault -Value $roleDefinition.isBuiltIn)
                            'CloudPkiActions'        = (Get-CloudPkiValueOrDefault -Value $cloudPkiActions)
                            'PrivilegedCloudPkiActions' = (Get-CloudPkiValueOrDefault -Value $privilegedActions -Default 'None')
                            'AssignmentCount'        = 0
                        }
                        State = ''
                    }) | Out-Null
                Continue
            }

            ForEach ($child in $childAssignments) {
                $assignment = $null
                $errorMark3 = $Error.Count
                Try {
                    $assignment = Invoke-MgGraphRequest -Method GET -Uri "https://$graphRoot/beta/deviceManagement/roleAssignments/$($child.id)"
                }
                Catch {
                    Write-Verbose "Inspect-CloudPKIRoleScoping: assignment $($child.id) could not be re-read from the top-level endpoint."
                    $assignment = $child
                    While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
                }

                $resourceScopes = @($assignment.resourceScopes | ForEach-Object { "$_" } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $scopeType = "$($assignment.scopeType)"
                $isScoped = ($resourceScopes.Count -gt 0 -and -not ($resourceScopes.Count -eq 1 -and $resourceScopes[0] -eq '0'))

                $memberNames = [System.Collections.Generic.List[string]]::new()
                ForEach ($memberId in @($assignment.members)) {
                    $principal = Resolve-CloudPkiPrincipal -Id "$memberId"
                    If ($null -eq $principal) { $memberNames.Add("Unresolved directory object $memberId") | Out-Null; Continue }
                    $type = "$($principal.'@odata.type')" -replace '#microsoft.graph.', ''
                    $label = "$($principal.displayName)"
                    If ("$($principal.userPrincipalName)".Length -gt 0) { $label = "$($principal.displayName) ($($principal.userPrincipalName))" }
                    $memberNames.Add("$label [$type]") | Out-Null
                }

                $assignmentRows.Add([PSCustomObject]@{
                        Name  = "$($roleDefinition.displayName) - $($assignment.displayName)"
                        Prop  = [PSCustomObject]@{
                            'ObjectClass'               = 'Intune Role Assignment'
                            'RoleDefinitionId'          = (Get-CloudPkiValueOrDefault -Value $roleDefinition.id)
                            'IsBuiltIn'                 = (Get-CloudPkiValueOrDefault -Value $roleDefinition.isBuiltIn)
                            'AssignmentId'              = (Get-CloudPkiValueOrDefault -Value $assignment.id)
                            'CloudPkiActions'           = (Get-CloudPkiValueOrDefault -Value $cloudPkiActions)
                            'PrivilegedCloudPkiActions' = (Get-CloudPkiValueOrDefault -Value $privilegedActions -Default 'None')
                            'ScopeType'                 = (Get-CloudPkiValueOrDefault -Value $scopeType)
                            'ResourceScopeTagIds'       = (Get-CloudPkiValueOrDefault -Value $resourceScopes -Default 'None (all resources)')
                            'IsScopeTagConfined'        = $(If ($isScoped) { 'True' } Else { 'False' })
                            'Members'                   = (Get-CloudPkiValueOrDefault -Value $memberNames -Default 'None')
                            'MemberCount'               = $memberNames.Count
                        }
                        State = ''
                    }) | Out-Null

                If ($privilegedActions.Count -gt 0 -and -not $isScoped -and $memberNames.Count -gt 0) { $sawUnscopedPrivileged = $true }
            }
        }

        $untaggedAuthorities = [System.Collections.Generic.List[object]]::new()
        ForEach ($authority in $pki.Authorities) {
            $tags = @($authority.roleScopeTagIds | ForEach-Object { "$_" } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $hasRealTag = ($tags.Count -gt 0 -and -not ($tags.Count -eq 1 -and $tags[0] -eq '0'))
            If ($hasRealTag) { Continue }

            $untaggedAuthorities.Add([PSCustomObject]@{
                    Name  = (Get-CloudPkiAuthorityLabel -Authority $authority)
                    Prop  = [PSCustomObject]@{
                        'ObjectClass'                = 'Certification Authority'
                        'CertificationAuthorityId'   = (Get-CloudPkiValueOrDefault -Value $authority.id)
                        'CertificationAuthorityType' = (Get-CloudPkiValueOrDefault -Value $authority.cloudCertificationAuthorityType)
                        'RoleScopeTagIds'            = (Get-CloudPkiValueOrDefault -Value $tags -Default 'None assigned')
                        'ScopeTagConfined'           = 'False'
                    }
                    State = ''
                }) | Out-Null
        }

        $directoryRoleContext = [System.Collections.Generic.List[string]]::new()
        $errorMark4 = $Error.Count
        Try {
            $directoryRoles = @(Invoke-CloudPkiGraphGet -Uri "https://$graphRoot/beta/roleManagement/directory/roleDefinitions" |
                Where-Object { "$($_.displayName)" -in @('Global Administrator', 'Intune Administrator') })
            ForEach ($directoryRole in $directoryRoles) {
                $roleAssignments = @(Invoke-CloudPkiGraphGet -Uri "https://$graphRoot/beta/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$($directoryRole.id)'")
                $directoryRoleContext.Add("$($directoryRole.displayName): $($roleAssignments.Count) active assignment(s)") | Out-Null
            }
        }
        Catch {
            Write-Verbose "Inspect-CloudPKIRoleScoping: directory role assignment counts unavailable."
            While ($Error.Count -gt $errorMark4) { $Error.RemoveAt(0) }
        }

        $key = ''
        If ($sawUnscopedPrivileged) { $key = 'BroadPrivilegedDelegation' }
        ElseIf ($sawAnyCloudPkiRole) { $key = 'ScopedDelegationInventory' }
        ElseIf ($untaggedAuthorities.Count -gt 0) { $key = 'AuthoritiesWithoutScopeTags' }

        If ([string]::IsNullOrWhiteSpace($key)) { Return $null }

        $finding.AffectedObjects.Add([PSCustomObject]@{
                Name  = 'Cloud PKI delegation summary'
                Prop  = [PSCustomObject]@{
                    'ObjectClass'                        = 'Summary'
                    'CertificationAuthoritiesInTenant'   = @($pki.Authorities).Count
                    'CertificationAuthoritiesWithoutScopeTag' = $untaggedAuthorities.Count
                    'CustomRolesCarryingCloudPkiActions' = $(If ($sawAnyCloudPkiRole) { 'True' } Else { 'False' })
                    'DiscoveredCloudPkiResourceOperations' = (Get-CloudPkiValueOrDefault -Value $discoveredOperations -Default 'Resource operation enumeration returned no Cloud PKI entries or was unavailable')
                    'BuiltInDirectoryRoleContext'        = (Get-CloudPkiValueOrDefault -Value $directoryRoleContext -Default 'Directory role assignment counts unavailable')
                    'Note'                               = 'Microsoft documents that the Microsoft Entra Intune Administrator role carries the built-in ability to create certification authorities independently of Intune custom roles.'
                }
                State = ''
            }) | Out-Null

        ForEach ($row in $assignmentRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $untaggedAuthorities) { $finding.AffectedObjects.Add($row) | Out-Null }

        If ($key -in @('ScopedDelegationInventory')) { Return $null }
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

Return Inspect-CloudPKIRoleScoping
