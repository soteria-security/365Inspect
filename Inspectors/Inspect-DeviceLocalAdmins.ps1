$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

# Shared reader for the Intune Windows configuration surface (settings catalog plus custom OMA-URI).
$intuneHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Intune-Helpers.ps1')

. $intuneHelper

Function Inspect-DeviceLocalAdmins {
    <#
        Local administrator on a managed Windows device is granted along two independent paths, and
        this inspector reports both:

          Entra     the Microsoft Entra Joined Device Local Administrator role, enableGlobalAdmins,
                    and azureADJoin.localAdmins.registeringUsers on the device registration policy
          Intune    the LocalUsersAndGroups Policy CSP, which defines membership of the built-in
                    local groups outright, plus the legacy RestrictedGroups CSP

        Reading only the Entra path, as this inspector did before, makes a tenant that grants a
        broad Entra group local administrator through Intune look identical to one that grants
        nothing at all.

        The Entra ID P1 gate applies only to the Entra path. The LocalUsersAndGroups CSP is an
        Intune capability, so the Intune path runs unconditionally and a P1 gap is recorded as a
        coverage entry rather than suppressing the whole finding.
    #>
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        # ---------------------------------------------------------------------------------
        # Intune path. Runs first and unconditionally: it does not depend on Entra ID P1.
        # ---------------------------------------------------------------------------------
        $intuneAssessed = $false
        $groupRows = @()
        $surface = $null

        If (Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)) {
            $intuneAssessed = $true
            $surface = Get-IntuneWindowsSurfaceSnapshot
            $groupRows = @(Get-IntuneLocalGroupRows -Snapshot $surface)
        }

        $unenforceable = [System.Collections.Generic.List[Object]]::new()

        ForEach ($row in $groupRows) {
            # A profile that writes the node but whose payload Intune masks is reported as present
            # and unread, never as an empty rule set, and never judged unenforceable: there are no
            # members to judge.
            $notReadable = [bool]($row.PSObject.Properties.Name -contains 'NotReadable' -and $row.NotReadable)
            $isAdmins = Test-IntuneIsAdministratorsGroup -Descriptor $row.GroupDesc
            $memberFacts = @($row.AddMembers | ForEach-Object { ConvertTo-IntuneMemberFacts -Member $_ })
            $noOps = @($memberFacts | Where-Object { $_.IsSilentNoOp })
            $ambiguous = @($memberFacts | Where-Object { $_.IsAmbiguous })

            If (-not $notReadable -and $row.IsAssigned -eq $true -and $isAdmins -ne $false -and $noOps.Count -gt 0) {
                $unenforceable.Add($row) | Out-Null
            }

            $results.Add([PSCustomObject]@{
                    Name  = "$($row.PolicyName): $($row.GroupDesc)"
                    Prop  = [PSCustomObject]@{
                        'Source'             = if ($row.Surface -eq 'CustomOmaUriLegacy') { 'Intune RestrictedGroups CSP' } else { 'Intune LocalUsersAndGroups CSP' }
                        'Surface'            = $row.Surface
                        'LocalGroup'         = $row.GroupDesc
                        'IsAdministrators'   = if ($null -eq $isAdmins) { 'Unresolved' } else { $isAdmins }
                        'Action'             = $row.Action
                        'Assigned'           = $row.IsAssigned
                        'Members'            = (@($row.AddMembers) -join '; ')
                        'MembersRemoved'     = (@($row.RemoveMembers) -join '; ')
                        'UnresolvableMembers' = (@($noOps | ForEach-Object { "$($_.Member) ($($_.Kind))" }) -join '; ')
                        'AmbiguousMembers'   = (@($ambiguous | ForEach-Object { "$($_.Member)" }) -join '; ')
                        'ValueReadable'      = (-not $notReadable)
                        'ReadDetail'         = if ($notReadable) { "$($row.Detail)" } else { '' }
                        'MatchMethod'        = $row.MatchMethod
                    }
                    State = ''
                }) | Out-Null
        }

        # ---------------------------------------------------------------------------------
        # Entra path. Gated on Entra ID P1, which is what assigning additional local
        # administrators on Entra joined devices requires.
        # ---------------------------------------------------------------------------------
        $entraAssessed = $false

        If (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)) {
            $entraAssessed = $true

            # Microsoft Entra Joined Device Local Administrator.
            $role = (Invoke-MgGraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryRoles?`$filter=roleTemplateId eq '9f06204d-73c1-4d4c-880a-6edb90606fd8'" -ErrorAction Stop).value.id

            If ($null -ne $role) {
                $roleMembers = (Invoke-MgGraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryRoles/$($role)/members" -ErrorAction Stop).value
                ForEach ($member in @($roleMembers)) {
                    $type = ("$(Get-IntuneField -InputObject $member -Name '@odata.type' -Default '')" -split '#microsoft.graph.')[-1]
                    $label = if ($type -eq 'group') { "$(Get-IntuneField -InputObject $member -Name 'displayName' -Default '')" }
                    else { "$(Get-IntuneField -InputObject $member -Name 'userPrincipalName' -Default '')" }
                    $results.Add([PSCustomObject]@{
                            Name  = "$label"
                            Prop  = [PSCustomObject]@{
                                'Source'      = 'Entra directory role'
                                'Role'        = 'Microsoft Entra Joined Device Local Administrator'
                                'PrincipalType' = $type
                                'Scope'       = 'Every Microsoft Entra joined Windows device'
                            }
                            State = ''
                        }) | Out-Null
                }
            }

            $registrationPolicy = (Invoke-MgGraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/policies/deviceRegistrationPolicy" -ErrorAction Stop).azureADJoin.localAdmins

            If ($registrationPolicy.enableGlobalAdmins) {
                $results.Add([PSCustomObject]@{
                        Name  = 'Global Administrators'
                        Prop  = [PSCustomObject]@{
                            'Source' = 'Entra device registration policy'
                            'Setting' = 'enableGlobalAdmins'
                            'Effect' = 'Every Global Administrator is a local administrator on every Microsoft Entra joined device.'
                        }
                        State = ''
                    }) | Out-Null
            }

            # deviceRegistrationMembership is abstract, so the @odata.type marker is the only way to
            # tell "everyone who joins" from an enumerated list. A read one level too shallow
            # returns null silently.
            $registeringType = ("$($registrationPolicy.registeringUsers.'@odata.type')" -split '#microsoft.graph.')[-1]

            If ($registeringType -eq 'allDeviceRegistrationMembership') {
                $results.Add([PSCustomObject]@{
                        Name  = 'All registering users'
                        Prop  = [PSCustomObject]@{
                            'Source' = 'Entra device registration policy'
                            'Setting' = 'azureADJoin.localAdmins.registeringUsers'
                            'Effect' = 'Any user who joins a device to Microsoft Entra becomes a local administrator on that device.'
                        }
                        State = ''
                    }) | Out-Null
            }

            If ($registeringType -eq 'enumeratedDeviceRegistrationMembership') {
                ForEach ($id in @($registrationPolicy.registeringUsers.groups)) {
                    $groupName = (Invoke-MgGraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$id" -ErrorAction Stop).displayName
                    $groupMembers = @((Invoke-MgGraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$id/members" -ErrorAction Stop).value.userPrincipalName)
                    $results.Add([PSCustomObject]@{
                            Name  = "$groupName"
                            Prop  = [PSCustomObject]@{
                                'Source' = 'Entra device registration policy'
                                'Setting' = 'azureADJoin.localAdmins.registeringUsers'
                                'PrincipalType' = 'group'
                                'MemberCount' = $groupMembers.Count
                                'Members' = ($groupMembers -join '; ')
                            }
                            State = ''
                        }) | Out-Null
                }

                ForEach ($id in @($registrationPolicy.registeringUsers.users)) {
                    $upn = (Invoke-MgGraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$id" -ErrorAction Stop).userPrincipalName
                    $results.Add([PSCustomObject]@{
                            Name  = "$upn"
                            Prop  = [PSCustomObject]@{
                                'Source' = 'Entra device registration policy'
                                'Setting' = 'azureADJoin.localAdmins.registeringUsers'
                                'PrincipalType' = 'user'
                            }
                            State = ''
                        }) | Out-Null
                }
            }
        }

        # Nothing on either path, and both paths were assessable. The objective is met.
        If ($results.Count -eq 0 -and $entraAssessed -and $intuneAssessed) { Return $null }

        $coverage = [ordered]@{
            'EntraPathAssessed'  = $entraAssessed
            'IntunePathAssessed' = $intuneAssessed
            'IntuneGroupRules'   = @($groupRows).Count
        }
        If (-not $entraAssessed) {
            $coverage['EntraPathGap'] = 'The tenant is not licensed for Microsoft Entra ID P1, so directory role and device registration local administrator assignment could not be evaluated.'
        }
        If (-not $intuneAssessed) {
            $coverage['IntunePathGap'] = 'The tenant is not licensed for Microsoft Intune Plan 1, so the LocalUsersAndGroups CSP could not be evaluated.'
        }
        If ($null -ne $surface -and $surface.Truncated) {
            $coverage['CoverageWarning'] = "Partial read. $(@($surface.Notes) -join ' ')"
        }

        # Neither path produced anything and at least one was not assessable: that is a licensing
        # gate, not a clean result.
        If ($results.Count -eq 0) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - device local administrators'
                    Prop  = [PSCustomObject]$coverage
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        ForEach ($entry in $results) { $finding.AffectedObjects.Add($entry) | Out-Null }
        $finding.AffectedObjects.Add([PSCustomObject]@{
                Name  = 'Assessment coverage'
                Prop  = [PSCustomObject]$coverage
                State = ''
            }) | Out-Null

        $conflicts = @($groupRows |
            Where-Object { $_.IsAssigned -eq $true -and "$($_.GroupDesc)" -ne '[not readable]' } |
            Group-Object -Property GroupDesc |
            Where-Object { @($_.Group | ForEach-Object { $_.PolicyId } | Sort-Object -Unique).Count -gt 1 })

        If ($conflicts.Count -gt 0) {
            Return $finding
        }

        If ($unenforceable.Count -gt 0) {
            Return $finding
        }

        Return $null
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - device local administrators'
                    Prop  = [PSCustomObject]@{
                        'Status' = 'Unlicensed'
                        'Detail' = "$($_.Exception.Message)"
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }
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

return Inspect-DeviceLocalAdmins
