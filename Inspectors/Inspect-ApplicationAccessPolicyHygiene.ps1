$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-ApplicationAccessPolicyHygiene {
    Try {
        # Application Access Policies, cached in a global shared with
        # Inspect-UnscopedExchangeAppPermissions and Inspect-ExchangeAppRBACScoping. The guard
        # keeps this inspector runnable on its own under -SelectedInspectors.
        #
        # Memo stamp. The cache lives in global scope and therefore survives for the life of the
        # PowerShell session, not the run. Without the stamp a second 365Inspect run in the same
        # session reuses the first run's Exchange data, which against a different tenant would
        # apply one tenant's scoping configuration to another tenant's applications. The schema
        # suffix additionally invalidates caches written by an older build of these files.
        # Kept in step with the other two inspectors in this family. They share the stamp, and a
        # mismatch between them would leave one reading a cache the others had already replaced.
        # The run id scopes the cache to a single run; see Inspect-ExchangeAppRBACScoping for why.
        $memoStamp = "$($global:tenantDomain)|$($global:SoteriaRunId)|exo-app-scoping-v2"

        # This inspector sorts first in the family, so in a full run its population block is the
        # one that actually executes. It must record the failure reason, because
        # Inspect-UnscopedExchangeAppPermissions reports that reason from this same memo. The
        # orchestrator redirects the warning stream to null (365Inspect.ps1:908), so a
        # Write-Warning alone would leave the operator with no explanation anywhere.
        if ($null -eq $global:SoteriaExoAppAccessPolicies -or "$($global:SoteriaExoAppAccessPolicies.Stamp)" -ne $memoStamp) {
            $aapState = @{ Available = $false; Data = @(); Error = ''; ErrorType = ''; Stamp = $memoStamp }
            # SOTERIA-VERIFIED 2026-10-21: the harness marks an inspector Errored when $Error grew
            # during its run and it returned no finding (365Inspect.ps1), and a CAUGHT error still
            # lands on $Error. This inspector deliberately returns $null when the read fails,
            # because Inspect-UnscopedExchangeAppPermissions raises the coverage gap from this same
            # memo; without the trim both inspectors report the one problem, one as a finding and
            # one as a tool failure.
            $errorMark = $Error.Count
            Try {
                $aapState.Data = @(Get-ApplicationAccessPolicy -ErrorAction Stop)
                $aapState.Available = $true
            }
            Catch {
                $aapState.Error = "$($_.Exception.Message)"
                $aapState.ErrorType = "$($_.Exception.GetType().FullName)"
                Write-Warning "Get-ApplicationAccessPolicy could not be read: $($_.Exception.Message)"
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
            $global:SoteriaExoAppAccessPolicies = $aapState
        }

        # An unreadable configuration is already surfaced as a coverage gap by
        # Inspect-UnscopedExchangeAppPermissions, so do not raise a second finding for it here.
        if (-not $global:SoteriaExoAppAccessPolicies.Available) { Return $null }

        $accessPolicies = @($global:SoteriaExoAppAccessPolicies.Data)
        if ($accessPolicies.Count -eq 0) { Return $null }

        # Resolve each distinct AppId against Microsoft Entra once. Policy counts are small, so a
        # filtered lookup per AppId is cheaper than sweeping every service principal in the tenant.
        $appIdResolution = @{}
        foreach ($policy in $accessPolicies) {
            $policyAppId = "$($policy.AppId)"
            if ([string]::IsNullOrWhiteSpace($policyAppId)) { continue }
            $lookupKey = $policyAppId.ToLower()
            if ($appIdResolution.ContainsKey($lookupKey)) { continue }

            $errorMark = $Error.Count
            Try {
                $matchedSp = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/servicePrincipals?`$filter=appId eq '$policyAppId'&`$select=id,displayName,appId").Value | Select-Object -First 1
                if ($null -ne $matchedSp) {
                    $appIdResolution[$lookupKey] = @{ Exists = $true; DisplayName = "$($matchedSp.displayName)" }
                }
                else {
                    $appIdResolution[$lookupKey] = @{ Exists = $false; DisplayName = '' }
                }
            }
            Catch {
                # A failed lookup must not be reported as a missing application.
                $appIdResolution[$lookupKey] = @{ Exists = $null; DisplayName = '' }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }

        # Track which AppIds have at least one RestrictAccess policy, so an application governed
        # only by deny lists can be distinguished from one that also has an allow list.
        $appIdsWithRestrict = @{}
        foreach ($policy in $accessPolicies) {
            if ("$($policy.AccessRight)" -eq 'RestrictAccess') {
                $appIdsWithRestrict["$($policy.AppId)".ToLower()] = $true
            }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $orphanedCount = 0
        $denyOnlyCount = 0
        $emptyScopeCount = 0

        foreach ($policy in $accessPolicies) {
            $policyAppId = "$($policy.AppId)"
            $lookupKey = $policyAppId.ToLower()
            $accessRight = "$($policy.AccessRight)"
            $scopeName = "$($policy.ScopeName)"

            $conditions = [System.Collections.Generic.List[String]]::new()

            # Orphaned: the policy names an application with no service principal in the tenant.
            $resolution = if ($appIdResolution.ContainsKey($lookupKey)) { $appIdResolution[$lookupKey] } else { @{ Exists = $null; DisplayName = '' } }
            $applicationState = if ($resolution.Exists -eq $true) { "Present ($($resolution.DisplayName))" }
            elseif ($resolution.Exists -eq $false) { 'Not found in this tenant' }
            else { 'Could not be resolved' }
            if ($resolution.Exists -eq $false) {
                $orphanedCount++
                $conditions.Add('Policy references an application that does not exist in this tenant, so it restricts nothing')
            }

            # Deny list: blocks the named mailboxes and permits everything else, including
            # mailboxes created after the policy was written.
            if ($accessRight -eq 'DenyAccess' -and -not $appIdsWithRestrict.ContainsKey($lookupKey)) {
                $denyOnlyCount++
                $conditions.Add('Application is governed only by DenyAccess, so every mailbox outside the scope group remains reachable')
            }

            # Scope group membership. Application Access Policies scope to mail-enabled security
            # groups; a lookup failure is recorded as unknown rather than treated as empty.
            $memberCount = 'Unknown'
            if (-not [string]::IsNullOrWhiteSpace($scopeName)) {
                $errorMark2 = $Error.Count
                Try {
                    $scopeMembers = @(Get-DistributionGroupMember -Identity $scopeName -ResultSize Unlimited -ErrorAction Stop)
                    $memberCount = "$($scopeMembers.Count)"
                    if ($scopeMembers.Count -eq 0) {
                        $emptyScopeCount++
                        $conditions.Add('Scope group has no members, so the configured restriction is unlikely to match intent')
                    }
                }
                Catch {
                    Write-Warning "Scope group '$scopeName' membership could not be read: $($_.Exception.Message)"
                    While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                }
            }

            $rows.Add([PSCustomObject]@{
                    Name  = if ([string]::IsNullOrWhiteSpace($scopeName)) { "Policy for application $policyAppId" } else { "Policy for application $policyAppId scoped to $scopeName" }
                    Prop  = [PSCustomObject]@{
                        'AppId'            = $policyAppId
                        'Application'      = $applicationState
                        'AccessRight'      = if ([string]::IsNullOrWhiteSpace($accessRight)) { 'Unknown' } else { $accessRight }
                        'ScopeGroup'       = if ([string]::IsNullOrWhiteSpace($scopeName)) { 'None' } else { $scopeName }
                        'ScopeGroupMembers' = $memberCount
                        'Description'      = if ([string]::IsNullOrWhiteSpace("$($policy.Description)")) { 'None' } else { "$($policy.Description)" }
                        'Conditions'       = if ($conditions.Count -eq 0) { 'None identified. Policy is a legacy mechanism scheduled for replacement by RBAC for Applications.' } else { ($conditions -join '; ') }
                    }
                    State = ''
                })
        }

        If ($rows.Count -eq 0) { Return $null }

        # Precedence runs from the condition that most misrepresents the security posture down to
        # the inventory case. A policy that protects nothing while looking like a control is worse
        # than one that protects less than intended.
        $discriminator = if ($orphanedCount -gt 0) { 'OrphanedPolicies' }
        elseif ($denyOnlyCount -gt 0) { 'DenyAccessOnlyPolicies' }
        elseif ($emptyScopeCount -gt 0) { 'EmptyScopeGroups' }
        else { 'LegacyPolicyModelInUse' }

        $finding.AffectedObjects = $rows
        If ($discriminator -in @('LegacyPolicyModelInUse')) { Return $null }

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

Return Inspect-ApplicationAccessPolicyHygiene
