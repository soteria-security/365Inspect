$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAAllResourcesWithExclusions {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = "Acquire $('Microsoft Entra ID P1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }
        $deadline = [datetime]"2026-06-15"
        $daysUntilDeadline = [int](($deadline - (Get-Date)).TotalDays)

        $uri = "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/policies?`$select=id,displayName,state,conditions,grantControls,sessionControls"
        $policies = [System.Collections.Generic.List[Object]]::new()
        Try {
            $resp = Invoke-MgGraphRequest -Uri $uri -Method GET -ErrorAction Stop
            if ($resp.value) { $policies.AddRange($resp.value) }
            $nextLink = $resp.'@odata.nextLink'
            while ($nextLink) {
                $resp = Invoke-MgGraphRequest -Uri $nextLink -Method GET -ErrorAction Stop
                if ($resp.value) { $policies.AddRange($resp.value) }
                $nextLink = $resp.'@odata.nextLink'
            }
        } Catch { Return $null }

        if ($policies.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($policy in $policies) {
            if ($policy.state -eq 'disabled') { continue }
            $includeApps = $policy.conditions.applications.includeApplications
            if ($includeApps -notcontains 'All') { continue }

            $excludeApps   = @($policy.conditions.applications.excludeApplications | Where-Object { $_ })
            $excludeUsers  = @($policy.conditions.users.excludeUsers | Where-Object { $_ })
            $excludeGroups = @($policy.conditions.users.excludeGroups | Where-Object { $_ })
            $excludeRoles  = @($policy.conditions.users.excludeRoles | Where-Object { $_ })

            $hasExclusions = ($excludeApps.Count + $excludeUsers.Count + $excludeGroups.Count + $excludeRoles.Count) -gt 0
            if (-not $hasExclusions) { continue }

            $rows.Add([PSCustomObject]@{
                Name  = $policy.displayName
                Prop  = [PSCustomObject]@{
                    'PolicyName'           = $policy.displayName
                    'PolicyState'          = $policy.state
                    'ExcludedApps'         = if ($excludeApps.Count -gt 0) { "$($excludeApps.Count) application(s)" } else { 'None' }
                    'ExcludedUsers'        = if ($excludeUsers.Count -gt 0) { "$($excludeUsers.Count) user(s)" } else { 'None' }
                    'ExcludedGroups'       = if ($excludeGroups.Count -gt 0) { "$($excludeGroups.Count) group(s)" } else { 'None' }
                    'ExcludedRoles'        = if ($excludeRoles.Count -gt 0) { "$($excludeRoles.Count) role(s)" } else { 'None' }
                    'EnforcementDeadline'  = $deadline.ToString('yyyy-MM-dd')
                    'DaysUntilEnforcement' = if ($daysUntilDeadline -gt 0) { "$daysUntilDeadline days" } else { 'ENFORCEMENT ACTIVE' }
                    'Action'               = 'Enforcement began June 15, 2026. Review each exclusion now and use the CA What-If tool to confirm impact'
                }
                State = ''
            })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects).Count -gt 0) { Return $finding }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-CAAllResourcesWithExclusions
