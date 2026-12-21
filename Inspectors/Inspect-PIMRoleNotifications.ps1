$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-PIMRoleNotifications {
    Try {
        $graph = "$(@($global:graphURI))"

        $license = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $license) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Privileged Identity Management Role Activation Notifications'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P2'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P2 to enable Privileged Identity Management, then re-run this inspector.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance'
            Return $finding
        }

        Function Invoke-PagedGraph ($uri) {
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
            If ($null -ne $response.Value) { $items.AddRange($response.Value) }
            While ($null -ne $response.'@odata.nextlink') {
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
                If ($null -ne $response.Value) { $items.AddRange($response.Value) }
            }
            Return $items
        }

        $rolesInUse = @{}
        foreach ($endpoint in @('roleEligibilitySchedules', 'roleAssignmentSchedules')) {
            foreach ($schedule in (Invoke-PagedGraph "https://$graph/v1.0/roleManagement/directory/$($endpoint)?`$select=roleDefinitionId")) {
                If ($schedule.roleDefinitionId) { $rolesInUse[[string]$schedule.roleDefinitionId] = $true }
            }
        }

        If ($rolesInUse.Count -eq 0) {
            Return $null
        }

        $roleNames = @{}
        foreach ($definition in (Invoke-PagedGraph "https://$graph/beta/roleManagement/directory/roleDefinitions?`$select=id,displayName,isPrivileged")) {
            $roleNames[[string]$definition.id] = $definition
        }

        $assignments = Invoke-PagedGraph "https://$graph/v1.0/policies/roleManagementPolicyAssignments?`$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'&`$expand=policy(`$expand=rules)"

        $rows = [System.Collections.Generic.List[Object]]::new()
        $withRecipients = 0
        $withoutRecipients = 0
        $disabled = 0
        $assessed = 0

        foreach ($assignment in $assignments) {
            $roleId = [string]$assignment.roleDefinitionId
            If (-not $rolesInUse.ContainsKey($roleId)) { continue }

            $rule = @($assignment.policy.rules | Where-Object { $_.id -eq 'Notification_Admin_EndUser_Assignment' })[0]
            If ($null -eq $rule) { continue }

            $assessed++

            $definition = $roleNames[$roleId]
            $roleName = If ($definition) { "$($definition.displayName)" } Else { $roleId }
            $recipients = @($rule.notificationRecipients | Where-Object { $_ })
            $level = "$($rule.notificationLevel)"
            $defaults = [bool]$rule.isDefaultRecipientsEnabled

            $state = If ($level -eq 'None') {
                $disabled++
                'Disabled'
            }
            ElseIf ($recipients.Count -gt 0) {
                $withRecipients++
                'Recipients configured'
            }
            Else {
                $withoutRecipients++
                'No additional recipients'
            }

            $rows.Add([PSCustomObject]@{
                    Name  = $roleName
                    Prop  = [PSCustomObject]@{
                        'Role Activation Alert'  = $state
                        'Notification Level'     = If ($level) { $level } Else { 'Not returned' }
                        'Additional Recipients'  = If ($recipients.Count -gt 0) { ($recipients -join ', ') } Else { 'None' }
                        'Default Recipients'     = If ($defaults) { 'Enabled, so role administrators receive the alert' } Else { 'Disabled' }
                        'Privileged Role'        = If ($definition -and $null -ne $definition.isPrivileged) { "$($definition.isPrivileged)" } Else { 'Unknown' }
                        'Policy'                 = "$($assignment.policyId)"
                    }
                    State = ''
                }) | Out-Null
        }

        If ($assessed -eq 0) {
            Return $null
        }

        $key = If ($disabled -gt 0) { 'ActivationAlertsDisabled' }
        ElseIf ($withRecipients -eq 0) { 'NoAdditionalRecipients' }
        ElseIf ($withoutRecipients -gt 0) { 'PartialRecipientCoverage' }
        Else { 'RecipientsConfigured' }

        $finding.AffectedObjects = $rows
        If ($key -in @('RecipientsConfigured')) { Return $null }

        Return $finding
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

Return Inspect-PIMRoleNotifications
