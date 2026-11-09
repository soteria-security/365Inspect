$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-UserConsentPermissions {
    Try {
        $authPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/authorizationPolicy").Value

        $permissionGrantPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/permissionGrantPolicies?`$expand=includes").value

        $customEntries = [System.Collections.Generic.List[Object]]::new()

        # Read the assigned permission grant policy. Prefer the current property
        # (defaultUserRolePermissions.permissionGrantPoliciesAssigned); fall back
        # to the legacy top-level alias permissionGrantPolicyIdsAssignedToDefaultUserRole
        # so the inspector keeps working if Microsoft removes the alias.
        $assignedPolicies = $authPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned
        If ($null -eq $assignedPolicies -or $assignedPolicies.Count -eq 0) {
            $assignedPolicies = $authPolicy.permissionGrantPolicyIdsAssignedToDefaultUserRole
        }

        If ($assignedPolicies -match "ManagePermissionGrantsForSelf.microsoft-user-default") {
            $userConsent = $assignedPolicies | Where-Object { $_ -match "ManagePermissionGrantsForSelf.microsoft-user-default" }

            $userConsentPermissions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=hasPermissionClassifications%20eq%20true&`$expand=delegatedPermissionClassifications").Value.delegatedPermissionClassifications

            $delegatedPermissions = [PSCustomObject]@{
                Policy                    = $userConsent
                TotalPermissionsProcessed = $null
                Prop                      = [PSCustomObject]@{
                    
                }
                State                     = ''
            }

            $adminRequired = @("Mail.Read", "Mail.ReadWrite", "Mail.ReadBasic", "Mail.Read.Shared", "Mail.ReadBasic.Shared", "Mail.ReadWrite.Shared", "MailboxItem.Read", "Calendars.Read", "Calendars.ReadBasic", "Calendars.ReadWrite", "Calendars.Read.Shared", "Calendars.ReadBasic.Shared", "Calendars.ReadWrite.Shared", "Chat.Read", "Chat.ReadWrite", "ChannelMessage.Read.All,OnlineMeetings.Read", "OnlineMeetings.ReadWrite", "OnlineMeetingTranscript.Read.All", "OnlineMeetingsRecording.Read.All", "Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All", "EAS.AccessAsUser.All", "EWS.AccessAsUser.All", "IMAP.AcessAsUser.All", "POP.AccessAsUser.All")

            If ($userConsent -eq 'ManagePermissionGrantsForSelf.microsoft-user-default-low') {
                $count = 0

                $delegatedPermissions.Prop | Add-Member -MemberType NoteProperty -Name "Allowed Publishers" -Value "All verified publishers and all applications published by $((Get-MgOrganization).DisplayName)"

                ForEach ($permission in ($userConsentPermissions | Where-Object { $_.classification -eq 'low' })) {
                    $count = $count += 1
                    $delegatedPermissions.Prop | Add-Member -MemberType NoteProperty -Name "Permission$count" -Value "Permission Name: $($permission.permissionName) Permission Risk Classification: $($permission.classification)"
                }

                $delegatedPermissions.TotalPermissionsProcessed = $count
            }
            ElseIf ($userConsent -eq 'ManagePermissionGrantsForSelf.microsoft-user-default-recommended') {
                $servicePrincipals = [System.Collections.Generic.List[Object]]::new()

                $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals")

                if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }

                while ($null -ne $query.'@odata.nextLink') {
                    $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                    if ($null -ne $query.Value) { $servicePrincipals.AddRange($query.Value) }
                }

                $allConsentableScopes = $servicePrincipals | ForEach-Object { 
                    $_.publishedPermissionScopes | Where-Object { $_.Type -eq "User" -and $_.IsEnabled -eq $true } 
                }

                $adminRequired = @("Mail.Read", "Mail.ReadWrite", "Mail.ReadBasic", "Mail.Read.Shared", "Mail.ReadBasic.Shared", "Mail.ReadWrite.Shared", "MailboxItem.Read", "Calendars.Read", "Calendars.ReadBasic", "Calendars.ReadWrite", "Calendars.Read.Shared", "Calendars.ReadBasic.Shared", "Calendars.ReadWrite.Shared", "Chat.Read", "Chat.ReadWrite", "ChannelMessage.Read.All", "OnlineMeetings.Read", "OnlineMeetings.ReadWrite", "OnlineMeetingTranscript.Read.All", "OnlineMeetingsRecording.Read.All", "Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All", "EAS.AccessAsUser.All", "EWS.AccessAsUser.All", "IMAP.AccessAsUser.All", "POP.AccessAsUser.All")

                $permissionsData = [System.Collections.Generic.List[Object]]::new()

                $count = 0
                $unclassifiedCount = 0
                $unclassifiedScopes = [System.Collections.Generic.List[Object]]::new()
                $classifiedScopes = [System.Collections.Generic.List[Object]]::new()

                ForEach ($scope in $allConsentableScopes) {
                    $permissionName = $scope.Value
                    if ($permissionName -in $adminRequired) {
                        continue
                    }

                    $count = $count + 1

                    $result = $userConsentPermissions | Where-Object { $permissionName -eq $_.permissionName } | Select-Object permissionName, classification

                    $classification = if ($result) { $result.classification } else { 'Unclassified' }

                    $permissionsData.Add([PSCustomObject]@{
                            PermissionName = $permissionName
                            Classification = $classification
                        })

                    if ($classification -eq 'Unclassified') {
                        $unclassifiedCount++
                        $unclassifiedScopes.Add($permissionName)
                    }
                    else {
                        $classifiedScopes.Add([PSCustomObject]@{
                                PermissionName = $permissionName
                                Classification = $classification
                            })
                    }
                }

                $permissionsData | ConvertTo-Json -Depth 10 | Out-File -Path (Join-Path $path 'UserConsentablePermissions.json')
                $permissionsData | Export-Excel -Path (Join-Path $path 'UserConsentablePermissions.xlsx') -AutoSize -TableStyle Medium2 -WorksheetName "UserConsentablePermissions"

                $delegatedPermissions.Prop | Add-Member -MemberType NoteProperty -Name "Allowed Publishers" -Value "Any publisher"

                $maxDisplayed = 20
                $displayedPermissions = [System.Collections.Generic.List[Object]]::new()
                $displayedPermissions.Add(($classifiedScopes | Select-Object -First $maxDisplayed))

                $remainingSlots = $maxDisplayed - $displayedPermissions.Count
                if ($remainingSlots -gt 0) {
                    $fillerUnclassified = $unclassifiedScopes | Select-Object -First $remainingSlots
                    foreach ($unclassName in $fillerUnclassified) {
                        $displayedPermissions.Add([PSCustomObject]@{
                                PermissionName = $unclassName
                                Classification = 'Unclassified'
                            })
                    }
                }

                for ($i = 0; $i -lt $displayedPermissions.Count; $i++) {
                    $permNum = $i + 1
                    $delegatedPermissions.Prop | Add-Member -MemberType NoteProperty -Name "Permission$permNum" -Value "Permission Name: $($displayedPermissions[$i].PermissionName) Permission Risk Classification: $($displayedPermissions[$i].Classification)"
                }

                $delegatedPermissions.Prop | Add-Member -MemberType NoteProperty -Name "Unclassified Permissions" -Value $unclassifiedCount

                $delegatedPermissions.Prop | Add-Member -MemberType NoteProperty -Name "Details" -Value "See supplemental document <i>UserConsentablePermissions.xlsx</i> for complete details"

                $delegatedPermissions.TotalPermissionsProcessed = $count
            }
        }

        $customPolicyIds = $assignedPolicies |
        Where-Object { $_ -match '^ManagePermissionGrantsForSelf\.' } |
        ForEach-Object { $_ -replace '^ManagePermissionGrantsForSelf\.', '' } |
        Where-Object { $_ -notin @('microsoft-user-default-low', 'microsoft-user-default-recommended') }

        ForEach ($id in $customPolicyIds) {
            $policyObj = $permissionGrantPolicies | Where-Object { $_.id -eq $id }
            If ($null -eq $policyObj) { Continue }

            $customEntry = [PSCustomObject]@{
                Name  = "Custom Permission Grant Policy: $($policyObj.displayName) (ID: $id)"
                Prop  = [PSCustomObject]@{}
                State = ''
            }

            $conditionCount = 0
            ForEach ($condition in $policyObj.includes) {
                $conditionCount++
                $customEntry.Prop | Add-Member -MemberType NoteProperty `
                    -Name "Condition$conditionCount" `
                    -Value "Classification: $($condition.permissionClassification) | Type: $($condition.permissionType) | Resource App: $($condition.resourceApplication)"
            }

            $customEntries.Add($customEntry)
        }

        $allAffected = [System.Collections.Generic.List[Object]]::new()
        If ($null -ne $delegatedPermissions) { $allAffected.Add($delegatedPermissions) }
        If ($customEntries.Count -gt 0) { $allAffected.AddRange($customEntries) }

        If ($allAffected.Count -gt 0) {
            $finding.AffectedObjects = $allAffected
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

Return Inspect-UserConsentPermissions
