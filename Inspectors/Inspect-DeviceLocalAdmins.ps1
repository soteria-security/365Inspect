$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DeviceLocalAdmins {
    Try {
        $licensed = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus" ).Value | Where-Object { $_.servicePlans.servicePlanName -like "AAD_Premium*" }
        
        If ($licensed) {
            Try {
                $role = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryRoles?`$filter=roleTemplateId eq '9f06204d-73c1-4d4c-880a-6edb90606fd8'" ).Value.id
            }
            Catch {
                Write-Error $_.Exception
            }
            # MFA Required to Register or Join Devices to Azure AD
            If ($null -ne $role) {
                Try {
                    $roleMembers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryRoles/$($role)/members" ).Value
                }
                Catch {
                    Write-Error $_.Exception
                }

                If ($roleMembers) {
                    $members = [System.Collections.Generic.List[Object]]::new()
                    foreach ($member in $roleMembers) {
                        If (($member.'@odata.Type' -split '#microsoft.graph.')[1] -eq 'user' ) {
                            $members.Add("$(($member.'@odata.Type' -split '#microsoft.graph.')[1]):$($member.userPrincipalName) by Entra role assignment")
                        }
                        If (($member.'@odata.Type' -split '#microsoft.graph.')[1] -eq 'group' ) {
                            $members.Add("$(($member.'@odata.Type' -split '#microsoft.graph.')[1]):$($member.displayName) by Entra role assignment")
                        }
                    }
                }
            }
        }

        $results = [System.Collections.Generic.List[Object]]::new()

        If ($members) {
            $results.AddRange($members)
        }

        $registrationPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/deviceRegistrationPolicy" ).azureADJoin.localAdmins

        If ($registrationPolicy.enableGlobalAdmins) {
            $results.Add("All Global Administrators are members of all registered devices Local Administrators group.")
        }
        If (($registrationPolicy.registeringUsers.'@odata.type' -split '#microsoft.graph.')[1] -eq 'allDeviceRegistrationMembership') {
            $results.Add("All users who register and join a device to Microsoft Entra is automatically added to the device local administrators group.")
        }
        If (($registrationPolicy.registeringUsers.'@odata.type' -split '#microsoft.graph.')[1] -eq 'enumeratedDeviceRegistrationMembership') {
            $results.Add("The following users and groups users who register and join a device to Microsoft Entra are automatically added to the device local administrators group.")

            if (! [string]::IsNullOrEmpty($registrationPolicy.registeringUsers.groups)) {
                $groups = [System.Collections.Generic.List[Object]]::new()

                Foreach ($id in $registrationPolicy.registeringUsers.groups) {
                    $groupName = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$id").displayName
                    $groupMembers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/groups/$id/members").value.userPrincipalName

                    ForEach ($mem in $groupMembers) {
                        $groups.Add("$mem via group $groupName")
                    }
                }

                if ($groups.Count -gt 0) { $results.AddRange($groups) }
            }

            if (! [string]::IsNullOrEmpty($registrationPolicy.registeringUsers.users)) {
                $users = [System.Collections.Generic.List[Object]]::new()

                Foreach ($id in $registrationPolicy.registeringUsers.users) {
                    $user = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$id" ).userPrincipalName

                    $users.Add("$user via direct assignment")
                }

                if ($users.Count -gt 0) { $results.AddRange($users) }
            }
        }

        $finding.AffectedObjects = $results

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

return Inspect-DeviceLocalAdmins
