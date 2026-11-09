$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-PIMRoleNotifications {
    Try {
        $graph = "$(@($global:graphURI))"

        # SOTERIA-VERIFIED 2026-10-18: Privileged Identity Management is satisfied by EITHER
        # Microsoft Entra ID P2 OR Microsoft Entra ID Governance. "You need either Microsoft Entra
        # ID Governance licenses or Microsoft Entra ID P2 licenses to use PIM and all of its
        # settings", and the Microsoft Entra ID Governance product requires only a prerequisite
        # containing the AAD_PREMIUM or AAD_PREMIUM_P2 service plan, so a tenant on Entra ID P1
        # plus ID Governance has PIM while holding no AAD_PREMIUM_P2 plan at all.
        #   https://learn.microsoft.com/en-us/entra/id-governance/licensing-fundamentals
        # The previous check compared one service plan with -eq, so every such tenant was told it
        # was unlicensed for a capability it holds.
        $license = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalog)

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
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'No Microsoft Entra role carries an eligible or active assignment'
                    Prop  = [PSCustomObject]@{
                        'Assessment Coverage' = 'Not assessed. The role activation notification rule is read per role, and no role currently holds an assignment to read it against.'
                        'Effect'              = 'Privileged Identity Management is licensed but no directory role is under its management, so there is no activation event for a notification to describe.'
                    }
                    State = ''
                }) | Out-Null
            Return $finding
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
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'No role management policy exposed a role activation notification rule'
                    Prop  = [PSCustomObject]@{
                        'Assessment Coverage' = 'Not assessed. Role management policy assignments returned no Notification_Admin_EndUser_Assignment rule for any role holding an assignment.'
                        'Effect'              = 'The activation notification configuration could not be read, so it is reported as a coverage gap rather than as a clean result.'
                    }
                    State = ''
                }) | Out-Null
            Return $finding
        }

        # Alerts enabled with recipients on every role is a pass, so it returns no finding rather
        # than being reported at this finding's severity.
        If ($disabled -eq 0 -and $withRecipients -gt 0 -and $withoutRecipients -eq 0) { Return $null }

        $finding.AffectedObjects = $rows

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
