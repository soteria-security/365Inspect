$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($out_path)

Function Inspect-DomainFromTenantID ($tenantId) {
    If (Get-MgContext) {
        Return (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/tenantRelationships/findTenantInformationByTenantId(tenantId='$tenantId')").defaultDomainName
    }
}

Function Inspect-CAPolicies {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: resolved through the shared rule table. The former
        # -match "AAD_PREMIUM*" read /subscribedSkus raw and flattened every service plan, so a
        # cancelled or zero-seat subscription still counted as held and this inspector contradicted
        # every gated one in the same run. The rule table applies capabilityStatus and prepaidUnits.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        $results = [System.Collections.Generic.List[Object]]::new()

        If ($licensed) {

            $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/policies/conditionalAccessPolicies").Value

            If ($secureDefault.IsEnabled -eq $true) {
                # The tenant is licensed for Conditional Access but is relying on Security Defaults.
                # This is treated as a finding that guides the client toward Conditional Access.
                $finding.AffectedObjects = "The tenant is licensed for Conditional Access but Security Defaults is enabled instead of Conditional Access policies."
            }
            ElseIf (($secureDefault.IsEnabled -eq $false) -and ($conditionalAccess.count -eq 0)) {
                $finding.AffectedObjects = 'No Conditional Access Policies found and Secure Defaults is not enabled'
            }
            else {
                $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'ConditionalAccess')
                $raw = New-Item -ItemType Directory -Force -Path (Join-Path $path 'RAW')

                Foreach ($policy in $conditionalAccess) {
                    $name = $policy.DisplayName

                    $pattern = '[\\\[\]\{\}/():;\*\"#<>\$&+!`|=\?@\s'']'

                    $name = $name -replace $pattern, '-'

                    $IncludedUsers = [System.Collections.Generic.List[Object]]::new()

                    $ExcludedUsers = [System.Collections.Generic.List[Object]]::new()

                    $IncludedGroups = [System.Collections.Generic.List[Object]]::new()

                    $ExcludedGroups = [System.Collections.Generic.List[Object]]::new()

                    $IncludedRoles = [System.Collections.Generic.List[Object]]::new()

                    $ExcludedRoles = [System.Collections.Generic.List[Object]]::new()

                    If ($policy.conditions.users.includeusers -eq "All") {
                        $IncludedUsers = "All"
                    }
                    Elseif ($policy.conditions.users.includeusers -eq "None") {
                        $IncludedUsers = "None"
                    }
                    Elseif ($policy.conditions.users.includeusers) {
                        $IncludedUsers = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($user in $policy.conditions.users.includeusers) {
                            $errorMark = $Error.Count
                            Try {
                                $IncludedUsers.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$user").DisplayName)
                            }
                            Catch {
                                $exc = $_.Exception

                                If ($exc.Message -match 'does not exist or one of its queried reference-property objects are not present.') {
                                    $IncludedUsers.Add($user)
                                }
                                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                            }
                        }
                    }

                    If ($policy.conditions.users.excludeusers -eq "All") {
                        $ExcludedUsers = "All"
                    }
                    Elseif ($policy.conditions.users.excludeusers -eq "None") {
                        $ExcludedUsers = "None"
                    }
                    Elseif ($policy.conditions.users.excludeusers) {
                        $ExcludedUsers = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($user in $policy.conditions.users.excludeusers) {
                            $errorMark2 = $Error.Count
                            Try {
                                $ExcludedUsers.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$user").DisplayName)
                            }
                            Catch {
                                $exc = $_.Exception

                                If ($exc.Message -match 'does not exist or one of its queried reference-property objects are not present.') {
                                    $ExcludedUsers.Add($user)
                                }
                                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                            }
                        }
                    }

                    If ($policy.conditions.users.includegroups -eq "All") {
                        $IncludedGroups = "All"
                    }
                    Elseif ($policy.conditions.users.includegroups) {
                        $IncludedGroups = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($group in $policy.conditions.users.includegroups) {
                            $errorMark3 = $Error.Count
                            Try {
                                $IncludedGroups.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$group").DisplayName)
                            }
                            Catch {
                                $exc = $_.Exception

                                If ($exc.Message -match 'does not exist or one of its queried reference-property objects are not present.') {
                                    $IncludedGroups.Add($group)
                                }
                                While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
                            }
                        }
                    }

                    If ($policy.conditions.users.excludegroups -eq "All") {
                        $ExcludedGroups = "All"
                    }
                    Elseif ($policy.conditions.users.excludegroups) {
                        $ExcludedGroups = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($group in $policy.conditions.users.excludegroups) {
                            $errorMark4 = $Error.Count
                            Try {
                                $ExcludedGroups.Add((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$group").DisplayName)
                            }
                            Catch {
                                $exc = $_.Exception

                                If ($exc.Message -match 'does not exist or one of its queried reference-property objects are not present.') {
                                    $ExcludedGroups.Add($group)
                                }
                                While ($Error.Count -gt $errorMark4) { $Error.RemoveAt(0) }
                            }
                        }
                    }

                    If ($policy.conditions.users.includeroles -eq "All") {
                        $IncludedRoles = "All"
                    }
                    Elseif ($policy.conditions.users.includeroles) {
                        $IncludedRoles = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($role in $policy.conditions.users.includeroles) {
                            $errorMark5 = $Error.Count
                            $roleName = $null
                            Foreach ($roleUri in @("https://$(@($global:graphURI))/v1.0/directoryRoleTemplates/$role", "https://$(@($global:graphURI))/v1.0/roleManagement/directory/roleDefinitions/$role")) {
                                Try {
                                    $roleName = (Invoke-GraphRequest -Method GET -Uri $roleUri).DisplayName
                                }
                                Catch {
                                    $roleName = $null
                                }
                                If ($roleName) { Break }
                            }
                            If ($roleName) { $IncludedRoles.Add($roleName) } Else { $IncludedRoles.Add($role) }
                            While ($Error.Count -gt $errorMark5) { $Error.RemoveAt(0) }
                        }
                    }

                    If ($policy.conditions.users.excluderoles -eq "All") {
                        $ExcludedRoles = "All"
                    }
                    Elseif ($policy.conditions.users.excluderoles) {
                        $ExcludedRoles = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($role in $policy.conditions.users.excluderoles) {
                            $errorMark6 = $Error.Count
                            $roleName = $null
                            Foreach ($roleUri in @("https://$(@($global:graphURI))/v1.0/directoryRoleTemplates/$role", "https://$(@($global:graphURI))/v1.0/roleManagement/directory/roleDefinitions/$role")) {
                                Try {
                                    $roleName = (Invoke-GraphRequest -Method GET -Uri $roleUri).DisplayName
                                }
                                Catch {
                                    $roleName = $null
                                }
                                If ($roleName) { Break }
                            }
                            If ($roleName) { $ExcludedRoles.Add($roleName) } Else { $ExcludedRoles.Add($role) }
                            While ($Error.Count -gt $errorMark6) { $Error.RemoveAt(0) }
                        }
                    }

                    If ([string]::IsNullOrEmpty($policy.conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes)) {
                        $IncludedGuests = "None"
                    }
                    Elseif ($policy.conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes) {
                        $IncludedGuests = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($type in $policy.conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes -split ',') {
                            $IncludedGuests.Add($type)
                        }
                    }

                    If ([string]::IsNullOrEmpty($policy.conditions.users.excludeGuestsOrExternalUsers)) {
                        $ExcludedGuests = "None"
                    }
                    Elseif ($policy.conditions.users.excludeGuestsOrExternalUsers) {
                        $ExcludedGuests = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($type in $policy.conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes -split ',') {
                            $ExcludedGuests.Add($type)
                        }
                    }

                    $sessionControls = $policy.sessioncontrols

                    $result = [PSCustomObject]@{
                        Name                     = $policy.DisplayName
                        State                    = $policy.State
                        IncludedApps             = $policy.conditions.applications.includeapplications
                        ExcludedApps             = $policy.conditions.applications.excludeapplications
                        IncludedUserActions      = $policy.conditions.includeuseractions
                        IncludedProtectionLevels = $policy.conditions.includeprotectionlevels
                        IncludedUsers            = $IncludedUsers
                        ExcludedUsers            = $ExcludedUsers
                        IncludedGuests           = $IncludedGuests
                        ExcludedGuests           = $ExcludedGuests
                        IncludedGroups           = $IncludedGroups
                        ExcludedGroups           = $ExcludedGroups
                        IncludedRoles            = $IncludedRoles
                        ExcludedRoles            = $ExcludedRoles
                        IncludedPlatforms        = $policy.conditions.platforms.includeplatforms
                        ExcludedPlatforms        = $policy.conditions.platforms.excludeplatforms
                        IncludedLocations        = $policy.conditions.locations.includelocations
                        ExcludedLocations        = $policy.conditions.locations.excludelocations
                        IncludedSignInRisk       = $policy.conditions.SignInRiskLevels
                        IncludedUserRiskLevels   = $policy.conditions.userRiskLevels
                        ClientAppTypes           = $policy.conditions.ClientAppTypes
                        GrantConditions          = $policy.grantcontrols.builtincontrols
                        ApplicationRestrictions  = $sessioncontrols.ApplicationEnforcedRestrictions
                        CloudAppSecurity         = $sessioncontrols.CloudAppSecurity
                        SessionLifetime          = $sessioncontrols.signinfrequency
                        PersistentBrowser        = $sessioncontrols.PersistentBrowser
                    }

                    If ($policy.conditions.users.excludeGuestsOrExternalUsers.externalTenants.members) {
                        $excludedTenants = [System.Collections.Generic.List[Object]]::new()
                        ForEach ($tenantId in $policy.conditions.users.excludeGuestsOrExternalUsers.externalTenants.members -split ',') {
                            $excludedTenants.Add((Inspect-DomainFromTenantID -tenantId $tenantId))
                        }

                        $result | Add-Member -MemberType NoteProperty -Name ExcludedGuestTenants -Value ($excludedTenants.defaultDomainName -join ',')
                    }

                    $policy | ConvertTo-Json -Depth 20 | Out-File -LiteralPath (Join-Path $raw "$($name)_Policy.json")
                    $result | ConvertTo-Json -Depth 100 | Out-File -LiteralPath (Join-Path $path "$($name)_Policy.json")

                    $results.Add($result.Name)
                }

                Return $null
            }
        }
        Else {
            $finding.AffectedObjects = "Tenant is not licensed for Conditional Access."
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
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

return Inspect-CAPolicies
