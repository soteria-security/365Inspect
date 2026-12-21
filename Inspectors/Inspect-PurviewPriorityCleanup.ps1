$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-PurviewPriorityCleanup {
    Try {
        $retentionCmd = Get-Command Get-RetentionCompliancePolicy -ErrorAction SilentlyContinue
        If ($null -eq $retentionCmd -or -not $retentionCmd.Parameters.ContainsKey('PriorityCleanup')) {
            Return $null
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        $cleanupPolicies = @(Get-RetentionCompliancePolicy -PriorityCleanup -DistributionDetail -ErrorAction Stop)

        foreach ($policy in $cleanupPolicies) {
            $props = @($policy.PSObject.Properties.Name)
            $rows.Add([PSCustomObject]@{
                    Name  = "Priority cleanup policy: $($policy.Name)"
                    Prop  = [PSCustomObject]@{
                        'Mode'                = if ($props -contains 'Mode') { "$($policy.Mode)" } else { 'Not reported' }
                        'Enabled'             = if ($props -contains 'Enabled') { "$($policy.Enabled)" } else { 'Not reported' }
                        'Workload'            = if ($props -contains 'Workload') { "$($policy.Workload)" } else { 'Not reported' }
                        'Distribution Status' = if ($props -contains 'DistributionStatus') { "$($policy.DistributionStatus)" } else { 'Not reported' }
                        'Created'             = if ($props -contains 'WhenCreated') { "$($policy.WhenCreated)" } else { 'Not reported' }
                        'Created By'          = if ($props -contains 'CreatedBy') { "$($policy.CreatedBy)" } else { 'Not reported' }
                        'Approval Model'      = 'Exchange requires three approvals (priority cleanup admin, retention manager, eDiscovery admin). SharePoint and OneDrive require one eDiscovery admin approval, and only where an eDiscovery hold applies.'
                        'Preservation Lock Override' = 'Unconditional for Exchange. For SharePoint and OneDrive only where the retention settings are delete-only.'
                    }
                    State = ''
                }) | Out-Null
        }

        $lockedPolicies = @()
        $errorMark = $Error.Count
        Try {
            $lockedPolicies = @(Get-RetentionCompliancePolicy -ErrorAction Stop |
                Where-Object { $_.PSObject.Properties.Name -contains 'RestrictiveRetention' -and $_.RestrictiveRetention -eq $true })
        }
        Catch {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Coverage gap: Preservation Lock state could not be read'
                    Prop  = [PSCustomObject]@{
                        'Detail' = "Get-RetentionCompliancePolicy failed: $($_.Exception.Message)"
                        'Effect' = 'Preservation Lock tiering for this finding could not be applied. Severity may understate the exposure.'
                    }
                    State = ''
                }) | Out-Null
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        foreach ($locked in $lockedPolicies) {
            $rows.Add([PSCustomObject]@{
                    Name  = "Preservation Lock in force: $($locked.Name)"
                    Prop  = [PSCustomObject]@{
                        'Mode'    = "$($locked.Mode)"
                        'Enabled' = "$($locked.Enabled)"
                        'Effect'  = 'Preservation Lock means no administrator can disable or reduce this policy. Priority cleanup overrides it unconditionally for Exchange, and for SharePoint or OneDrive where the retention settings are delete-only.'
                    }
                    State = ''
                }) | Out-Null
        }

        foreach ($roleName in @('Priority Cleanup Admin', 'Priority Cleanup Viewer')) {
            $errorMark2 = $Error.Count
            Try {
                $assignments = @(Get-ManagementRoleAssignment -Role $roleName -ErrorAction Stop)
            }
            Catch {
                $rows.Add([PSCustomObject]@{
                        Name  = "Coverage gap: role '$roleName' could not be queried"
                        Prop  = [PSCustomObject]@{
                            'Detail' = "$($_.Exception.Message)"
                            'Effect' = 'Assignments for this role were not evaluated. Absence of a finding for this role is not evidence that none exist.'
                        }
                        State = ''
                    }) | Out-Null
                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                continue
            }

            $outsideOrgManagement = @($assignments | Where-Object { "$($_.RoleAssigneeName)" -ne 'Organization Management' })

            foreach ($assignment in $outsideOrgManagement) {
                $rows.Add([PSCustomObject]@{
                        Name  = "$($roleName) assigned outside Organization Management: $($assignment.RoleAssigneeName)"
                        Prop  = [PSCustomObject]@{
                            'Role'               = $roleName
                            'Assignee'           = "$($assignment.RoleAssigneeName)"
                            'Assignee Type'      = "$($assignment.RoleAssigneeType)"
                            'Assignment Enabled' = "$($assignment.Enabled)"
                            'Why This Is Listed' = 'Microsoft adds this role to Organization Management automatically. Any other role group holding it was granted manually and is a deliberate delegation worth confirming.'
                        }
                        State = ''
                    }) | Out-Null
            }
        }

        $watchedOperations = @('PriorityCleanupTagApplied', 'PriorityCleanupDelete', 'PriorityCleanupFileRecycled')
        $alertCmd = Get-Command Get-ProtectionAlert -ErrorAction SilentlyContinue
        If ($null -ne $alertCmd -and $alertCmd.Parameters.ContainsKey('IncludeRuleXml')) {
            $errorMark3 = $Error.Count
            Try {
                $alerts = @(Get-ProtectionAlert -IncludeRuleXml -ErrorAction Stop)
                $matched = [System.Collections.Generic.List[string]]::new()
                foreach ($alert in $alerts) {
                    $blob = ''
                    foreach ($prop in $alert.PSObject.Properties) {
                        If ("$($prop.Name)" -match '(?i)xml|filter|condition') { $blob += " $($prop.Value)" }
                    }
                    foreach ($operation in $watchedOperations) {
                        If ($blob -match [regex]::Escape($operation)) { $matched.Add("$($alert.Name) -> $operation") | Out-Null }
                    }
                }
                If ($matched.Count -eq 0) {
                    $rows.Add([PSCustomObject]@{
                            Name  = 'No alert policy watches a published priority cleanup operation'
                            Prop  = [PSCustomObject]@{
                                'Operations Searched' = ($watchedOperations -join ', ')
                                'Alert Policies Read' = "$($alerts.Count)"
                                'Effect'              = 'Permanent deletion through priority cleanup would be recorded in the audit log but would not raise an alert.'
                            }
                            State = ''
                        }) | Out-Null
                }
                Else {
                    $rows.Add([PSCustomObject]@{
                            Name  = 'Alert coverage present for priority cleanup operations'
                            Prop  = [PSCustomObject]@{ 'Matching Alert Policies' = ($matched -join '; ') }
                            State = ''
                        }) | Out-Null
                }
            }
            Catch {
                $rows.Add([PSCustomObject]@{
                        Name  = 'Coverage gap: alert policies could not be read'
                        Prop  = [PSCustomObject]@{
                            'Detail' = "$($_.Exception.Message)"
                            'Effect' = 'Alert coverage for priority cleanup operations was not evaluated.'
                        }
                        State = ''
                    }) | Out-Null
                While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
            }
        }

        $errorMark4 = $Error.Count
        Try {
            $auditConfig = Get-AdminAuditLogConfig -ErrorAction Stop
            If (-not $auditConfig.UnifiedAuditLogIngestionEnabled) {
                $rows.Add([PSCustomObject]@{
                        Name  = 'Unified audit log ingestion is disabled'
                        Prop  = [PSCustomObject]@{
                            'UnifiedAuditLogIngestionEnabled' = "$($auditConfig.UnifiedAuditLogIngestionEnabled)"
                            'Effect'                          = 'Microsoft requires auditing to be enabled at least one day before the first priority cleanup policy runs. Without it, the priority cleanup approval and deletion trail is not recorded and simulation results cannot be viewed.'
                        }
                        State = ''
                    }) | Out-Null
            }
        }
        Catch {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Coverage gap: unified audit configuration could not be read'
                    Prop  = [PSCustomObject]@{
                        'Detail' = "$($_.Exception.Message)"
                        'Effect' = 'Audit prerequisite for priority cleanup was not evaluated.'
                    }
                    State = ''
                }) | Out-Null
            While ($Error.Count -gt $errorMark4) { $Error.RemoveAt(0) }
        }

        If ($rows.Count -eq 0) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Priority cleanup is available and unused'
                    Prop  = [PSCustomObject]@{
                        'Priority Cleanup Policies' = '0'
                        'Tenant Default'            = 'Microsoft enables priority cleanup by default at the tenant level. No client action created this state.'
                    }
                    State = ''
                }) | Out-Null
        }

        $key = if ($cleanupPolicies.Count -gt 0) { 'PoliciesConfigured' }
        elseif ($lockedPolicies.Count -gt 0) { 'CapabilityAvailableWithLockedRetention' }
        else { 'CapabilityAvailableUnused' }

        $finding.AffectedObjects = $rows
        If ($key -in @('CapabilityAvailableUnused')) { Return $null }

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

Return Inspect-PurviewPriorityCleanup
