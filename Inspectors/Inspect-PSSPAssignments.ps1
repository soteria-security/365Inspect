$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

<#
.SYNOPSIS
    Check for Microsoft Azure Active Directory and Microsoft Graph Command Line Tools Service Prinicipals.
.DESCRIPTION
    This script checks for configured Service Prinicipals needed to secure access to Microsoft Azure Active Directory and Microsoft Graph Command Line Tools modules.  
.COMPONENT
    PowerShell, Azure Active Directory PowerShell Module, and sufficient rights to change Tenant settings
.ROLE
    Recommended to run as Global Admin or Application Admin
.FUNCTIONALITY
    Check for Microsoft Azure Active Directory and Microsoft Graph Command Line Tools Service Prinicipals.
#>

Function Inspect-SPAssignments {
    Try {
        $appIds = @("1b730954-1685-4b74-9bfd-dac224a7b894", "14d82eec-204b-4c2f-b7e8-296a70dab67e")

        $assignments = [System.Collections.Generic.List[Object]]::new()

        $results = [System.Collections.Generic.List[Object]]::new()

        #Check for Service Prinicpals
        Foreach ($appId in $appIds) {
            $errorMark = $Error.Count
            Try {
                $sPrincipal = @((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=appId eq '$appId'").Value.id)[0]

                # A tenant that has never used this first-party client has no service principal for
                # it, so the filter returns nothing. Interpolating the empty id built
                # /servicePrincipals//appRoleAssignedTo, which Graph answers 400. Nothing is assigned
                # where nothing is provisioned, so move on to the next client.
                If ([string]::IsNullOrWhiteSpace("$sPrincipal")) { Continue }

                $users = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals/$($sPrincipal)/appRoleAssignedTo").Value

                foreach ($user in $users) {
                    $assignedTo = [PSCustomObject]@{
                        Name        = $user.principalDisplayName
                        Application = $user.resourceDisplayName
                        Type        = $user.principalType
                    }

                    $assignments.Add($assignedTo)
                }
            }
            Catch {
                # $void is never assigned, so this returned $null and abandoned the whole inspector on
                # the first client that failed, hiding whatever the second one had assigned.
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                Continue
            }
        }

        if ($assignments.Count -gt 0) {
            $assignmentsGrouped = $assignments | Group-Object Application

            Foreach ($assignment in $assignmentsGrouped) {
                $result = [PSCustomObject]@{
                    Name  = $assignment.Name
                    Prop  = [PSCustomObject]@{
                    }
                    State = ''
                }

                $count = 0

                ForEach ($principal in $assignment.Group) {
                    If ($principal.Type -eq 'Group') {
                        $group = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups?`$filter=displayName eq '$($principal.Name)'").value.id

                        $members = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$group/members").value.displayName

                        ForEach ($member in $members) {
                            $count++

                            $assigneeDetails = [PSCustomObject]@{
                                "AssignmentPath$count"  = 'Group'
                                "GroupAssignment$count" = $principal.Name
                            }

                            $assignee = [PSCustomObject]@{
                                "Assignee$count"        = $member
                                "AssigneeDetails$count" = $assigneeDetails
                            }

                            $result.Prop | Add-Member -MemberType NoteProperty -Name "Assignee$count" -Value $assignee."Assignee$count"
                            $result.Prop | Add-Member -MemberType NoteProperty -Name "AssigneeDetails$count" -Value $assignee."AssigneeDetails$count"
                        }
                    }
                    Else {
                        $count++

                        $assigneeDetails = [PSCustomObject]@{
                            "AssignmentPath$count" = 'Direct'
                        }

                        $assignee = [PSCustomObject]@{
                            "Assignee$count"        = $principal.Name
                            "AssigneeDetails$count" = $assigneeDetails
                        }

                        $result.Prop | Add-Member -MemberType NoteProperty -Name "Assignee$count" -Value $assignee."Assignee$count"
                        $result.Prop | Add-Member -MemberType NoteProperty -Name "AssigneeDetails$count" -Value $assignee."AssigneeDetails$count"
                    }
                }

                $results.Add($result)
            }
        }

        If ($results.Count -ne 0) {
            $finding.AffectedObjects = $results | Sort-Object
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

Return Inspect-SPAssignments
