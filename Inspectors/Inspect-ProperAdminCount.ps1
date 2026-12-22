$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-ProperAdminCount {
    Try {
        # SOTERIA-VERIFIED 2026-10-19: this flag gates the Privileged Identity Management endpoints
        # below, and PIM is satisfied by EITHER Microsoft Entra ID P2 OR Microsoft Entra ID
        # Governance: "You need either Microsoft Entra ID Governance licenses or Microsoft Entra ID
        # P2 licenses to use PIM and all of its settings", and the ID Governance product requires
        # only a prerequisite containing AAD_PREMIUM or AAD_PREMIUM_P2.
        #   https://learn.microsoft.com/en-us/entra/id-governance/licensing-fundamentals
        # Comparing AAD_PREMIUM_P2 with -eq skipped the PIM path in a tenant on Entra ID P1 plus ID
        # Governance, which has PIM, so eligible role assignments went unreported. Resolved before
        # any Graph call, at no cost: the catalog is read once per run.
        $license = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalogCached)

        If ($license) {
            $gaRole = (Invoke-GraphRequest  -Method Get -Uri "/beta/roleManagement/directory/roleDefinitions?`$filter=displayName eq 'Global Administrator'").Value

            $gaRoleMembers = (Invoke-GraphRequest  -Method Get -Uri "/beta/roleManagement/directory/roleAssignmentSchedules?`$filter=roleDefinitionId eq '$(($gaRole).templateId)'&`$select=principalId,appScopeId,status,assignmentType,memberType,scheduleInfo").Value

            $results = [System.Collections.Generic.List[Object]]::new()

            foreach ($member in $gaRoleMembers) {
                $user = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($member.principalId)")
                $info = [PSCustomObject]@{
                    Name       = ($user.displayName)
                    UPN        = if ([string]::IsNullOrWhiteSpace($user.userPrincipalName)) { $user.id } else { $user.userPrincipalName }
                    Assigned   = $($member.assignmentType)
                    MemberType = $($member.MemberType)
                    Role       = ($gaRole).DisplayName
                }

                $result = [PSCustomObject]@{
                    Name  = $($info.Name)
                    Prop  = [PSCustomObject]@{
                        UPN                = $($info.UPN)
                        'Assignment State' = $($info.Assigned)
                        'Assignment Type'  = $($info.MemberType)
                    }
                    State = ''
                }

                $results.Add($result)
            }

            $num_global_admins = ($results | Measure-Object).Count

            If (($num_global_admins -lt 2) -or ($num_global_admins -gt 4)) {
                $finding.AffectedObjects = $results
            }
        }
        Else {
            # SOTERIA-VERIFIED 2026-11-21: ungated. Listing a directory role's members needs no licence:
            # "Using built-in roles in Microsoft Entra ID is free" (learn.microsoft.com/en-us/entra/fundamentals/licensing).
            # The P1 gate that stood here reported "not licensed" for the whole Free tenant population.
            $gaRole = (Invoke-GraphRequest  -Method Get -Uri "/beta/directoryRoles?`$filter=displayName eq 'Global Administrator'").Value
            $gaRoleMembers = (Invoke-GraphRequest  -Method Get -Uri "/beta/directoryRoles/$(($gaRole).Id)/members").Value

            $results = [System.Collections.Generic.List[Object]]::new()

            foreach ($member in $gaRoleMembers) {
                $user = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($member.id)")
                $info = [PSCustomObject]@{
                    Name     = ($member.displayName)
                    UPN      = if ([string]::IsNullOrWhiteSpace($member.userPrincipalName)) { $member.id } else { $member.userPrincipalName }
                    IsSynced = [bool]($member.onPremisesSyncEnabled)
                }

                $result = [PSCustomObject]@{
                    Name  = $($info.Name)
                    Prop  = [PSCustomObject]@{
                        UPN            = $($info.UPN)
                        'IsOn-Premise' = $($info.IsSynced)
                    }
                    State = ''
                }

                $results.Add($result)
            }

            $num_global_admins = ($results | Measure-Object).Count

            If (($num_global_admins -lt 2) -or ($num_global_admins -gt 4)) {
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

return Inspect-ProperAdminCount
