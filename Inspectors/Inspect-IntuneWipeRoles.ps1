$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = $out_path

Function Inspect-IntuneWipeRoles {
    Try {
        $license = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value.ServicePlans |
        Where-Object { $_.ServicePlanName -eq 'AAD_PREMIUM_P2' }

        # ================= CONFIG =================
        $WipeActions = @(
            'Microsoft.Intune_RemoteTasks_WipeClient',
            'Microsoft.Intune_ManagedDevices_Delete',
            'Microsoft.Intune_RemoteTasks_RetireClient',
            'Microsoft.Intune_RemoteTasks_Wipe',
            'Microsoft.Intune_RemoteTasks_Retire',
            'Microsoft.Intune_RemoteTasks_CleanWindowsDevice'
        )

        $EntraWipeRoleNames = @(
            'Global Administrator',
            'Intune Administrator',
            'Cloud Device Administrator'
        )

        # ================= CACHES =================
        $DirectoryCache = @{}
        $GroupMemberCache = @{}
        $DeviceCache = @()
        $ScopeTagMap = @{}

        # ================= HELPERS =================
        function Invoke-PagedGraphRequest {
            param([string]$Uri)

            $results = [System.Collections.Generic.List[object]]::new()
            do {
                $response = Invoke-MgGraphRequest -Method GET -Uri $Uri
                if ($response.value) { $results.AddRange($response.value) }
                $Uri = $response.'@odata.nextLink'
            } while ($Uri)

            return $results
        }

        Function Inspect-DirectoryObject {
            param([string]$Id)

            if ($DirectoryCache.ContainsKey($Id)) { return $DirectoryCache[$Id] }

            try {
                $obj = Invoke-MgGraphRequest -Method GET -Uri "/beta/directoryObjects/$Id"
                $DirectoryCache[$Id] = $obj
                return $obj
            }
            catch { return $null }
        }

        Function Inspect-TransitiveMembersCached {
            param([string]$GroupId)

            if ($GroupMemberCache.ContainsKey($GroupId)) { return $GroupMemberCache[$GroupId] }

            $members = Invoke-PagedGraphRequest -Uri "/beta/groups/$GroupId/transitiveMembers"
            $filtered = $members | Where-Object {
                ($_.'@odata.type' -match 'user') -or ($_.'@odata.type' -match 'servicePrincipal')
            }

            $GroupMemberCache[$GroupId] = $filtered
            return $filtered
        }

        Function Inspect-DisplayName {
            param($obj)

            if ($obj.'@odata.type' -match 'user') { return "$($obj.displayName) ($($obj.userPrincipalName))" }
            elseif ($obj.'@odata.type' -match 'servicePrincipal') { return "$($obj.displayName) [ServicePrincipal]" }
            else { return $obj.displayName }
        }

        function Resolve-PIMAssignmentType {
            param($start, $end)

            if (-not $start -and -not $end) { return "Permanent" }
            if ($end) {
                if ((Get-Date) -gt [datetime]$end) { return "Expired" }
                else { return "TimeBound" }
            }
            return "Unknown"
        }

        function Add-IntuneResult {
            param(
                [string]$MemberId,
                $RoleDef,
                [string]$ScopeType,
                $ResourceScopes,
                [int]$DeviceCount,
                $MatchedActions
            )

            $obj = Inspect-DirectoryObject $MemberId
            if (-not $obj) {
                Write-Host "        [!] Could not resolve directory object: $MemberId" -ForegroundColor Yellow
                return
            }

            $type = $obj.'@odata.type' -replace '#microsoft.graph.', ''

            if ($type -eq 'group') {

                Write-Host "        [-] Expanding group '$($obj.displayName)'..." -ForegroundColor DarkCyan
                $groupMembers = Inspect-TransitiveMembersCached $MemberId

                foreach ($m in $groupMembers) {
                    $Results.Add([PSCustomObject]@{
                            Identity       = Inspect-DisplayName $m
                            Role           = $RoleDef.displayName
                            RoleId         = $RoleDef.id
                            Source         = "Intune"
                            AccessPath     = "Group ($($obj.displayName))"
                            ScopeType      = $ScopeType
                            ScopeTags      = ($ResourceScopes -join ',')
                            DeviceCount    = $DeviceCount
                            Actions        = ($MatchedActions -join ',')
                            PIM_State      = $null
                            AssignmentType = $null
                        })
                }

            }
            elseif ($type -in @('user', 'servicePrincipal')) {

                $Results.Add([PSCustomObject]@{
                        Identity       = Inspect-DisplayName $obj
                        Role           = $RoleDef.displayName
                        RoleId         = $RoleDef.id
                        Source         = "Intune"
                        AccessPath     = "Direct"
                        ScopeType      = $ScopeType
                        ScopeTags      = ($ResourceScopes -join ',')
                        DeviceCount    = $DeviceCount
                        Actions        = ($MatchedActions -join ',')
                        PIM_State      = $null
                        AssignmentType = $null
                    })

            }
            else {
                Write-Host "        [?] Skipping unsupported object type '$type' ($MemberId)" -ForegroundColor DarkYellow
            }
        }

        function Add-EntraResult {
            param(
                $Principal,
                [string]$RoleName,
                [string]$RoleId,
                [string]$AccessPath,
                [string]$PIMState,
                [string]$AssignmentType
            )

            $Results.Add([PSCustomObject]@{
                    Identity       = Inspect-DisplayName $Principal
                    Role           = $RoleName
                    RoleId         = $RoleId
                    Source         = "EntraID"
                    AccessPath     = $AccessPath
                    ScopeType      = "AllDevices"
                    ScopeTags      = "N/A"
                    DeviceCount    = $DeviceCache.Count
                    Actions        = "Implicit Full Intune Control"
                    PIM_State      = $PIMState
                    AssignmentType = $AssignmentType
                })
        }

        # ================= DEVICE CACHE =================
        Write-Host "[*] Fetching managed devices..." -ForegroundColor Cyan
        $DeviceCache = Invoke-PagedGraphRequest -Uri "/beta/deviceManagement/managedDevices?`$select=id,deviceName,roleScopeTagIds"

        foreach ($d in $DeviceCache) {
            foreach ($tag in $d.roleScopeTagIds) {
                if (-not $ScopeTagMap.ContainsKey($tag)) {
                    $ScopeTagMap[$tag] = [System.Collections.Generic.List[object]]::new()
                }
                $ScopeTagMap[$tag].Add($d)
            }
        }

        Write-Host "[*] Device cache built: $($DeviceCache.Count) devices, $($ScopeTagMap.Count) scope tags." -ForegroundColor Cyan

        # ================= RESULT =================
        $Results = [System.Collections.Generic.List[object]]::new()

        # ================= INTUNE ROLES =================
        Write-Host "[*] Fetching Intune role definitions..." -ForegroundColor Cyan
        $roleDefs = Invoke-PagedGraphRequest -Uri "/beta/deviceManagement/roleDefinitions"

        Write-Host "[*] Processing $($roleDefs.Count) role definitions..." -ForegroundColor Cyan

        foreach ($roleDef in $roleDefs) {

            $allowed = [System.Collections.Generic.List[string]]::new()
            foreach ($perm in $roleDef.rolePermissions) {
                foreach ($ra in $perm.resourceActions) {
                    foreach ($action in $ra.allowedResourceActions) { $allowed.Add($action) }
                }
            }

            $matched = $allowed | Where-Object { $_ -in $WipeActions } | Select-Object -Unique
            if (-not $matched) { continue }

            Write-Host "  [+] Role '$($roleDef.displayName)' matches wipe actions." -ForegroundColor Green

            # Fetch assignment IDs via the child endpoint (correctly scoped to this role),
            # then re-fetch each one from the top-level endpoint where 'members' is populated.
            $childAssignments = Invoke-PagedGraphRequest -Uri "/beta/deviceManagement/roleDefinitions/$($roleDef.id)/roleAssignments"

            $roleAssignments = [System.Collections.Generic.List[object]]::new()
            foreach ($child in $childAssignments) {
                try {
                    $full = Invoke-MgGraphRequest -Method GET -Uri "/beta/deviceManagement/roleAssignments/$($child.id)"
                    $roleAssignments.Add($full)
                }
                catch {
                    Write-Host "      [!] Could not re-fetch assignment '$($child.displayName)' ($($child.id)): $_" -ForegroundColor Red
                }
            }

            if (-not $roleAssignments -or $roleAssignments.Count -eq 0) {
                Write-Host "      No assignments found for this role." -ForegroundColor Yellow
                continue
            }

            Write-Host "      Found $($roleAssignments.Count) assignment(s)." -ForegroundColor Green

            foreach ($assignment in $roleAssignments) {

                if ($assignment.scopeType -and $assignment.scopeType -ne 'resourceScope') {
                    $devices = $DeviceCache
                    $scopeType = $assignment.scopeType
                }
                elseif ($assignment.resourceScopes -and $assignment.resourceScopes.Count -gt 0) {
                    $devices = [System.Collections.Generic.List[object]]::new()
                    foreach ($tag in $assignment.resourceScopes) {
                        if ($ScopeTagMap.ContainsKey($tag)) { $devices.AddRange($ScopeTagMap[$tag]) }
                    }
                    $scopeType = "Scoped"
                }
                else {
                    $devices = $DeviceCache
                    $scopeType = "AllDevices"
                }

                $deviceCount = ($devices | Select-Object -Unique id).Count
                $memberIds = $assignment.members

                if (-not $memberIds -or $memberIds.Count -eq 0) {
                    Write-Host "      [!] Assignment '$($assignment.displayName)' has no members." -ForegroundColor Yellow
                    continue
                }

                Write-Host "        Members: $($memberIds.Count)" -ForegroundColor DarkGreen

                foreach ($memberId in $memberIds) {
                    Add-IntuneResult `
                        -MemberId       $memberId `
                        -RoleDef        $roleDef `
                        -ScopeType      $scopeType `
                        -ResourceScopes $assignment.resourceScopes `
                        -DeviceCount    $deviceCount `
                        -MatchedActions $matched
                }
            }
        }

        # ================= ENTRA ROLE ASSIGNMENTS =================
        Write-Host "[*] Fetching Entra role definitions..." -ForegroundColor Cyan
        $entraRoles = Invoke-PagedGraphRequest -Uri "/beta/roleManagement/directory/roleDefinitions"

        $RoleIdToName = @{}
        foreach ($r in $entraRoles) {
            if ($r.displayName -in $EntraWipeRoleNames) { $RoleIdToName[$r.id] = $r.displayName }
        }

        if ($license) {
            # ===== PIM PATH (AAD P2) =====
            # Covers both active-assigned and eligible-assigned principals via PIM schedule instances.
            Write-Host "[*] AAD P2 detected — using PIM schedule instance endpoints." -ForegroundColor Cyan

            $PIM_Active = Invoke-PagedGraphRequest -Uri "/beta/roleManagement/directory/roleAssignmentScheduleInstances"
            $PIM_Eligible = Invoke-PagedGraphRequest -Uri "/beta/roleManagement/directory/roleEligibilityScheduleInstances"

            function Process-PIM {
                param($assignment, [string]$State)

                if (-not $RoleIdToName.ContainsKey($assignment.roleDefinitionId)) { return }

                $roleName = $RoleIdToName[$assignment.roleDefinitionId]
                $assignType = Resolve-PIMAssignmentType $assignment.startDateTime $assignment.endDateTime

                $obj = Inspect-DirectoryObject $assignment.principalId
                if (-not $obj) { return }

                $type = $obj.'@odata.type' -replace '#microsoft.graph.', ''

                if ($type -eq 'group') {
                    $targets = Inspect-TransitiveMembersCached $assignment.principalId
                    $access = "Group ($($obj.displayName))"
                }
                else {
                    $targets = @($obj)
                    $access = "Direct"
                }

                foreach ($t in $targets) {
                    Add-EntraResult `
                        -Principal      $t `
                        -RoleName       $roleName `
                        -RoleId         $assignment.roleDefinitionId `
                        -AccessPath     $access `
                        -PIMState       $State `
                        -AssignmentType $assignType
                }
            }

            foreach ($a in $PIM_Active) { Process-PIM $a "Active" }
            foreach ($a in $PIM_Eligible) { Process-PIM $a "Eligible" }
        }
        else {
            # ===== NON-PIM PATH (no AAD P2) =====
            # Falls back to standard role assignment endpoint — only reflects directly
            # assigned (non-eligible) principals. No PIM schedule data is available.
            Write-Host "[*] No AAD P2 license detected — falling back to standard role assignments." -ForegroundColor Yellow

            $standardAssignments = Invoke-PagedGraphRequest -Uri "/beta/roleManagement/directory/roleAssignments?`$expand=principal"

            foreach ($assignment in $standardAssignments) {

                if (-not $RoleIdToName.ContainsKey($assignment.roleDefinitionId)) { continue }

                $roleName = $RoleIdToName[$assignment.roleDefinitionId]
                $principal = $assignment.principal

                if (-not $principal) {
                    # principal may not have expanded — fall back to a direct fetch
                    $principal = Inspect-DirectoryObject $assignment.principalId
                }

                if (-not $principal) { continue }

                $type = $principal.'@odata.type' -replace '#microsoft.graph.', ''

                if ($type -eq 'group') {
                    $targets = Inspect-TransitiveMembersCached $principal.id
                    $access = "Group ($($principal.displayName))"
                }
                else {
                    $targets = @($principal)
                    $access = "Direct"
                }

                foreach ($t in $targets) {
                    Add-EntraResult `
                        -Principal      $t `
                        -RoleName       $roleName `
                        -RoleId         $assignment.roleDefinitionId `
                        -AccessPath     $access `
                        -PIMState       "Active" `
                        -AssignmentType "Permanent"
                }
            }
        }

        # ================= OUTPUT =================
        Write-Host "`n[*] Enumeration complete. Total results: $($Results.Count)" -ForegroundColor Cyan

        $sorted = $Results | Sort-Object DeviceCount -Descending

        $sorted | Export-Excel -Path (Join-Path $path 'Intune_Wipe_Exposure.xlsx') -TableName "WipeExposure" -TableStyle Medium16 -AutoFilter -AutoSize
        $sorted | ConvertTo-Json -Depth 5 | Out-File (Join-Path $path 'Intune_Wipe_Exposure.json')

        $reportObjects = $sorted | ForEach-Object {
            [PSCustomObject]@{
                Name  = $_.Identity
                Prop  = @{
                    Role           = $_.Role
                    Source         = $_.Source
                    AccessPath     = $_.AccessPath
                    ScopeType      = $_.ScopeType
                    DeviceCount    = $_.DeviceCount
                    PIM_State      = $_.PIM_State
                    AssignmentType = $_.AssignmentType
                }
                State = ''
            }
        }

        If ($sorted) {
            $finding.AffectedObjects = $reportObjects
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

Return Inspect-IntuneWipeRoles
