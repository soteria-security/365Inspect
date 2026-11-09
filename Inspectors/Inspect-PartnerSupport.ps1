$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

function Inspect-PartnerSupport {
    Try {
        $adminRoles = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryRoles").Value | Where-Object { $_.DisplayName -like "Partner Tier*" }

        $results = [System.Collections.Generic.List[Object]]::new()

        ForEach ($role in $adminRoles) {
            $roleMembers = @()

            $roleMembers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$($role.roleTemplateId)'").Value

            $users = [System.Collections.Generic.List[Object]]::new()

            If ($roleMembers.count -gt 0) {
                Foreach ($member in $roleMembers) {
                    If ($member.roleDefinitionId -eq $role.roleTemplateId) {
                        $entity = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($member.principalId)")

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
                $result = [PSCustomObject]@{
                    Name  = $user
                    Prop  = [PSCustomObject]@{
                        Role = $role.DisplayName
                    }
                    State = ''
                }
                $results.Add($result)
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

return Inspect-PartnerSupport
