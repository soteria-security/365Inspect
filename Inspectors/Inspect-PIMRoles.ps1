$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-PIMRoles {
    Try {
        $license = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $license) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Users Found in Microsoft Entra PIM Roles'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P2'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P2 to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance'
            Return $finding
        }

        If ($license) {
            $data = [System.Collections.Generic.List[Object]]::new()

            # Helper: paged GET against Graph with built-in 429 retry.
            function Invoke-PagedGraph ($uri) {
                $items = [System.Collections.Generic.List[Object]]::new()
                Try {
                    $response = Invoke-GraphRequest -Method GET -Uri $uri
                }
                Catch {
                    If ($_.Exception.Message -match "(429)") {
                        Start-Sleep -Seconds 5
                        $response = Invoke-GraphRequest -Method GET -Uri $uri
                    }
                    Else {
                        Throw
                    }
                }
                if ($null -ne $response.Value) { $items.AddRange($response.Value) }
                while ($null -ne $response.'@odata.nextlink') {
                    Try {
                        $response = Invoke-GraphRequest -Method GET -Uri "$($response.'@odata.nextlink')"
                    }
                    Catch {
                        If ($_.Exception.Message -match "(429)") {
                            Start-Sleep -Seconds 5
                            $response = Invoke-GraphRequest -Method GET -Uri "$($response.'@odata.nextlink')"
                        }
                        Else {
                            Throw
                        }
                    }
                    if ($null -ne $response.Value) { $items.AddRange($response.Value) }
                }
                return $items
            }

            # Pull both active and PIM-eligible role assignments; $expand=roleDefinition
            # avoids a per-row roleDefinitions/{id} follow-up.
            $activeRoles = Invoke-PagedGraph "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignmentSchedules?`$expand=roleDefinition"
            $eligibleRoles = Invoke-PagedGraph "https://$(@($global:graphURI))/beta/roleManagement/directory/roleEligibilitySchedules?`$expand=roleDefinition"

            # Known Graph gap: the roleDefinition returned via $expand omits isPrivileged.
            # Pull it from the roleDefinitions endpoint directly and look it up by id.
            $privilegedLookup = @{}
            foreach ($def in (Invoke-PagedGraph "https://$(@($global:graphURI))/beta/roleManagement/directory/roleDefinitions?`$select=id,isPrivileged")) {
                $privilegedLookup[$def.id] = $def.isPrivileged
            }

            $ADRoles = [System.Collections.Generic.List[Object]]::new()
            foreach ($r in $activeRoles) {
                $r | Add-Member -MemberType NoteProperty -Name 'AssignmentSource' -Value 'Active' -Force
                $ADRoles.Add($r)
            }
            foreach ($r in $eligibleRoles) {
                $r | Add-Member -MemberType NoteProperty -Name 'AssignmentSource' -Value 'Eligible' -Force
                $ADRoles.Add($r)
            }

            # Cache for principals already resolved during this run.
            $principalCache = @{}

            foreach ($role in $ADRoles) {
                If ($null -eq $role.MemberType) { continue }

                $definition = $role.roleDefinition
                If ($null -eq $definition) { continue }

                $principalId = $role.principalId
                If (-not $principalCache.ContainsKey($principalId)) {
                    $errorMark = $Error.Count
                    Try {
                        $principalCache[$principalId] = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$principalId"
                    }
                    Catch {
                        $principalCache[$principalId] = $null
                        While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                    }
                }
                $principal = $principalCache[$principalId]
                If ($null -eq $principal) { continue }

                $assignedValue = If (-not [string]::IsNullOrEmpty($role.assignmentType)) { $role.assignmentType } Else { $role.AssignmentSource }

                $roleInfoBase = [PSCustomObject]@{
                    Enabled      = $definition.isEnabled
                    RoleType     = If ($definition.isBuiltIn) { "BuiltIn" } Else { "Custom" }
                    IsPrivileged = If ($null -ne $definition.isPrivileged) { $definition.isPrivileged } Else { $privilegedLookup[$definition.id] }
                    Assigned     = $assignedValue
                    MemberType   = $role.MemberType
                }

                If ($principal.'@odata.type' -eq '#microsoft.graph.group') {
                    # Expand group membership so the report shows individual humans, not just the group.
                    $groupName = $principal.displayName
                    $members = Invoke-PagedGraph "https://$(@($global:graphURI))/beta/groups/$principalId/members"

                    foreach ($member in $members) {
                        # Skip nested groups - record only direct user members.
                        If ($member.'@odata.type' -ne '#microsoft.graph.user') { continue }

                        $memberRoleInfo = $roleInfoBase | Select-Object *
                        $memberRoleInfo.MemberType = "Group Assigned"
                        $memberRoleInfo | Add-Member -MemberType NoteProperty -Name 'GroupName' -Value $groupName -Force

                        $info = [PSCustomObject]@{
                            Name  = $member.displayName
                            Prop  = [PSCustomObject]@{
                                RoleName = $definition.displayName
                                RoleInfo = $memberRoleInfo
                            }
                            State = ''
                        }
                        $data.Add($info)
                    }
                }
                Else {
                    $info = [PSCustomObject]@{
                        Name  = $principal.displayName
                        Prop  = [PSCustomObject]@{
                            RoleName = $definition.displayName
                            RoleInfo = $roleInfoBase
                        }
                        State = ''
                    }
                    $data.Add($info)
                }
            }

            If ($data.Count -gt 0) {
                $results = [System.Collections.Generic.List[Object]]::new()

                $dataGrouped = $data | Group-Object Name

                ForEach ($grp in $dataGrouped) {
                    $result = [PSCustomObject]@{
                        Name  = $grp.Name
                        Prop  = [PSCustomObject]@{

                        }
                        State = ''
                    }

                    $count = 0

                    ForEach ($dataGroup in $grp.Group.Prop) {
                        $count ++

                        $result.Prop | Add-Member -MemberType NoteProperty -Name $("RoleName$count") -Value $dataGroup.RoleName -ErrorAction SilentlyContinue
                        $result.Prop | Add-Member -MemberType NoteProperty -Name $("RoleInfo$count") -Value $dataGroup.RoleInfo -ErrorAction SilentlyContinue
                    }

                    $results.Add($result)
                }

                $finding.AffectedObjects = $results
            }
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

Return Inspect-PIMRoles
