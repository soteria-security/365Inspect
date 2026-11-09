$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-ProperAdminCount {
    Try {
        $license = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value.ServicePlans | Where-Object { $_.ServicePlanName -eq 'AAD_PREMIUM_P2' }

        If ($license) {
            $gaRole = (Invoke-GraphRequest  -Method Get -Uri "/beta/roleManagement/directory/roleDefinitions?`$filter=displayName eq 'Global Administrator'").Value

            $gaRoleMembers = (Invoke-GraphRequest  -Method Get -Uri "/beta/roleManagement/directory/roleAssignmentSchedules?`$filter=roleDefinitionId eq '$(($gaRole).templateId)'&`$select=principalId,appScopeId,status,assignmentType,memberType,scheduleInfo").Value

            $results = [System.Collections.Generic.List[Object]]::new()

            foreach ($member in $gaRoleMembers) {
                $user = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($member.principalId)")
                $info = [PSCustomObject]@{
                    Name       = ($user.displayName)
                    UPN        = ($user.userPrincipalName)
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
            $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

            If ($tenantLicense.ServicePlanName -match '\bAAD_PREMIUM\b') {   
                $gaRole = (Invoke-GraphRequest  -Method Get -Uri "/beta/directoryRoles?`$filter=displayName eq 'Global Administrator'").Value
                $gaRoleMembers = (Invoke-GraphRequest  -Method Get -Uri "/beta/directoryRoles/$(($gaRole).Id)/members").Value

                $results = [System.Collections.Generic.List[Object]]::new()

                foreach ($member in $gaRoleMembers) {
                    $user = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($member.id)")
                    $info = [PSCustomObject]@{
                        Name     = ($member.displayName)
                        UPN      = ($member.userPrincipalName)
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
            Else {
                $finding.AffectedObjects = "Tenant is not licensed to query this information."
            }
        }

        If ($finding.AffectedObjects -eq 'Tenant is not licensed to query this information.') {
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

return Inspect-ProperAdminCount
