$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-AdminsNoMFA {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)
        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Administrators with No Multi-Factor Authentication'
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

        If ($licensed) {
            $adminRoleIds = @("62e90394-69f5-4237-9190-012177145e10", "194ae4cb-b126-40b2-bd5b-6091b380977d", "f28a1f50-f6e7-4571-818b-6a12f2af6b6c", "29232cdf-9323-42fd-ade2-1d097af3e4de", "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9", "729827e3-9c14-49f7-bb1b-9608f156bbb8", "b0f54661-2d74-4c50-afa3-1ec803f12efe", "fe930be7-5e62-47db-91af-98c3a49a38b1", "c4e39bd9-1100-46d3-8c65-fb160da0071f", "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", "158c047a-c907-4556-b7ef-446551a6b5f7", "966707d0-3269-4727-9be2-8c3a10f19b9d", "7be44c8a-adaf-4e2a-84d6-ab2649e08a13", "e8611ab8-c189-46e8-94e1-60213ab1f814")

            $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")
                
            $adminMFACAPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value | Where-Object { ($_.state -eq "Enabled") -and ($_.grantcontrols.builtincontrols -eq "Mfa") }
        
            $partnerOrgs = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/crossTenantAccessPolicy/partners").Value

            $MFAviaCA = $false

            If ($adminMFACAPolicies) {
                $count = 0
                foreach ($id in $adminRoleIds) {
                    If ($adminMFACAPolicies.conditions.users.includeroles -contains $id) {
                        $count++
                    }
                    ElseIf ($adminMFACAPolicies.conditions.users.includeUsers -eq 'All') {
                        $count++
                    }
                }

                If ($count -eq ($adminRoleIds | Measure-Object).Count) {
                    $MFAviaCA = $true
                }
            } 

            # Compensating controls (Security Defaults, or MFA-enforcing Conditional Access
            # policies) downgrade severity but do not suppress the finding.
                $adminRoles = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryRoles").Value | Where-Object { $_.DisplayName -like "*Admin*" }

                $mfaReport = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/reports/authenticationMethods/userRegistrationDetails?`$filter=isMfaRegistered eq false and isMfaCapable eq true").Value)

                $results = [System.Collections.Generic.List[Object]]::new()

                $criticalRoles = 0

                $allRoleMembers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignments").Value

                ForEach ($role in $adminRoles) {
                    $users = [System.Collections.Generic.List[Object]]::new()

                    If ($allRoleMembers.count -gt 0) {
                        Foreach ($member in $allRoleMembers) {
                            If ($member.roleDefinitionId -eq $role.roleTemplateId) {
                                $entity = $null
                                Try {
                                    $entity = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($member.principalId)")
                                }
                                Catch {
                                    If ("$($_.ToString()) $($_.Exception.Message)" -notmatch 'Request_ResourceNotFound|NotFound') { Throw }
                                }
                                If ($null -eq $entity) { Continue }

                                If ($entity.'@odata.type' -eq '#microsoft.graph.user') {
                                    $users.Add($entity.userPrincipalName)
                                }
                                If ($entity.'@odata.type' -eq '#microsoft.graph.group') {
                                    $groupMembers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$(($entity).Id)/members").Value

                                    foreach ($groupMember in $groupMembers) {
                                        $users.Add($groupMember.userPrincipalName)
                                    }
                                }
                            }
                        }
                    }

                    foreach ($user in $Users) {
                        If ($mfaReport.userPrincipalName -contains $user) {
                            $message = [PSCustomObject]@{
                                Name  = $user
                                Prop  = [PSCustomObject]@{
                                    Role          = $role.DisplayName
                                    MemberType    = $mfaReport.userType
                                    MFAConfigured = $mfaReport.isMfaRegistered
                                }
                                State = ''
                            }

                            $results.Add($message)

                            If ($role.roleTemplateId -in $adminRoleIds) {
                                $criticalRoles += 1
                            }
                        }
                    }
                }

                If ($results.Count -ne 0) {
                    $finding.AffectedObjects.AddRange([object[]]@($results | Sort-Object))
                }

            # Compute the discriminator. Order preserves the original precedence: an MFA-enforcing
            # Conditional Access policy or Security Defaults overrides the role-based rating, which
            # is Critical when a critical role is affected and High otherwise.
            $discriminator =
                if ($MFAviaCA) { 'MFAEnforcedViaConditionalAccess' }
                elseif ($secureDefault.IsEnabled -eq $true) { 'MFAEnforcedViaSecurityDefaults' }
                elseif ($criticalRoles -gt 0) { 'CriticalRoleAdminsNoMFA' }
                else { 'AdminsNoMFA' }
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            If ($discriminator -in @('MFAEnforcedViaConditionalAccess', 'MFAEnforcedViaSecurityDefaults')) { Return $null }
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $_"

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

return Inspect-AdminsNoMFA
