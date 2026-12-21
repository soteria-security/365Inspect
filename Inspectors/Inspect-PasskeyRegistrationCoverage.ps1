$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Inspect-PasskeyRegistrationCoverage {
    Try {
        $graph = "https://$(@($global:graphURI))"

        function Get-PagedGraph ($uri) {
            $items = [System.Collections.Generic.List[Object]]::new()
            while (-not [string]::IsNullOrWhiteSpace($uri)) {
                $response = Invoke-GraphRequest -Method GET -Uri $uri
                if ($null -ne $response.value) { $items.AddRange(@($response.value | Where-Object { $null -ne $_ })) }
                $uri = "$($response.'@odata.nextLink')"
            }
            return $items.ToArray()
        }

        $config = Invoke-GraphRequest -Method GET -Uri "$graph/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/Fido2"

        $users = @{}
        foreach ($user in @(Get-PagedGraph "$graph/beta/users?`$select=id,userPrincipalName,displayName,accountEnabled,userType,assignedLicenses&`$top=999")) {
            if ($user.accountEnabled -ne $true) { continue }
            if ("$($user.userType)" -eq 'Guest') { continue }
            $users["$($user.id)"] = $user
        }

        $roleNames = @{}
        foreach ($role in @(Get-PagedGraph "$graph/beta/roleManagement/directory/roleDefinitions?`$select=id,displayName")) {
            $roleNames["$($role.id)"] = "$($role.displayName)"
        }

        $assignments = [System.Collections.Generic.List[Object]]::new()
        foreach ($assignment in @(Get-PagedGraph "$graph/beta/roleManagement/directory/roleAssignments")) {
            $assignments.Add($assignment)
        }

        $eligibilityRead = $false
        If (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2 or Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalogCached)) {
            $errorMark = $Error.Count
            Try {
                foreach ($schedule in @(Get-PagedGraph "$graph/beta/roleManagement/directory/roleEligibilitySchedules")) {
                    $assignments.Add($schedule)
                }
                $eligibilityRead = $true
            }
            Catch {
                If (-not (Test-LicenseBlockedError -ErrorRecord $_)) { Throw }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }

        $principalRoles = @{}
        foreach ($assignment in $assignments) {
            $principalId = "$($assignment.principalId)"
            if ([string]::IsNullOrWhiteSpace($principalId)) { continue }
            $roleName = $roleNames["$($assignment.roleDefinitionId)"]
            if ([string]::IsNullOrWhiteSpace($roleName)) { $roleName = "$($assignment.roleDefinitionId)" }
            if (-not $principalRoles.ContainsKey($principalId)) { $principalRoles[$principalId] = @{} }
            $principalRoles[$principalId][$roleName] = $true
        }

        $adminRoles = @{}
        $groupCandidates = [System.Collections.Generic.List[string]]::new()
        foreach ($principalId in @($principalRoles.Keys)) {
            if ($users.ContainsKey($principalId)) {
                if (-not $adminRoles.ContainsKey($principalId)) { $adminRoles[$principalId] = @{} }
                foreach ($roleName in @($principalRoles[$principalId].Keys)) { $adminRoles[$principalId][$roleName] = $true }
            }
            else {
                $groupCandidates.Add($principalId)
            }
        }

        for ($start = 0; $start -lt $groupCandidates.Count; $start += 1000) {
            $end = [System.Math]::Min([int]($start + 999), [int]($groupCandidates.Count - 1))
            $body = ConvertTo-Json -InputObject @{ ids = @($groupCandidates[$start..$end]) } -Depth 3 -Compress
            $response = Invoke-GraphRequest -Method POST -Uri "$graph/v1.0/directoryObjects/getByIds" -Body $body -ContentType 'application/json'
            foreach ($group in @($response.value | Where-Object { $null -ne $_ -and "$($_.'@odata.type')" -eq '#microsoft.graph.group' })) {
                $groupId = "$($group.id)"
                foreach ($member in @(Get-PagedGraph "$graph/beta/groups/$groupId/transitiveMembers?`$select=id&`$top=999")) {
                    $memberId = "$($member.id)"
                    if (-not $users.ContainsKey($memberId)) { continue }
                    if (-not $adminRoles.ContainsKey($memberId)) { $adminRoles[$memberId] = @{} }
                    foreach ($roleName in @($principalRoles[$groupId].Keys)) { $adminRoles[$memberId][$roleName] = $true }
                }
            }
        }

        $inScope = @{}
        foreach ($userId in @($users.Keys)) {
            if ((@($users[$userId].assignedLicenses).Count -gt 0) -or $adminRoles.ContainsKey($userId)) {
                $inScope[$userId] = $users[$userId]
            }
        }

        $ids = @($inScope.Keys)
        If ($ids.Count -eq 0) { Return $null }

        $inScopeAdmins = @($ids | Where-Object { $adminRoles.ContainsKey($_) }).Count

        If ("$($config.state)" -ne 'enabled') {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Passkey (FIDO2) Authentication Method Policy'
                    Prop  = [PSCustomObject]@{
                        'State'         = If ([string]::IsNullOrWhiteSpace("$($config.state)")) { 'Not Set' } Else { "$($config.state)" }
                        'UsersInScope'  = $ids.Count
                        'AdminsInScope' = $inScopeAdmins
                    }
                    State = ''
                })
            Return $finding
        }

        $methodsByUser = @{}
        for ($start = 0; $start -lt $ids.Count; $start += 20) {
            $end = [System.Math]::Min([int]($start + 19), [int]($ids.Count - 1))
            $chunk = @($ids[$start..$end])
            $requests = [System.Collections.Generic.List[Object]]::new()
            for ($i = 0; $i -lt $chunk.Count; $i++) {
                $requests.Add([PSCustomObject]@{ id = "$i"; method = 'GET'; url = "/users/$($chunk[$i])/authentication/methods" })
            }
            $body = ConvertTo-Json -InputObject @{ requests = $requests.ToArray() } -Depth 5 -Compress
            $response = Invoke-GraphRequest -Method POST -Uri "$graph/beta/`$batch" -Body $body -ContentType 'application/json'

            $answered = @{}
            foreach ($item in @($response.responses)) {
                $status = [int]$item.status
                if ($status -ge 200 -and $status -lt 300) {
                    $slot = [int]$item.id
                    $methodsByUser[$chunk[$slot]] = @($item.body.value | Where-Object { $null -ne $_ })
                    $answered[$slot] = $true
                }
            }
            for ($i = 0; $i -lt $chunk.Count; $i++) {
                if (-not $answered.ContainsKey($i)) {
                    $methodsByUser[$chunk[$i]] = @(Get-PagedGraph "$graph/beta/users/$($chunk[$i])/authentication/methods")
                }
            }
        }

        $results = [System.Collections.Generic.List[Object]]::new()
        $adminCount = 0
        foreach ($userId in $ids) {
            $types = @(@($methodsByUser[$userId]) | ForEach-Object { "$($_.'@odata.type')" })
            if ($types -contains '#microsoft.graph.fido2AuthenticationMethod') { continue }

            $user = $inScope[$userId]
            $isAdmin = $adminRoles.ContainsKey($userId)
            if ($isAdmin) { $adminCount++ }
            $registered = @($types | ForEach-Object { ($_ -replace '^#microsoft\.graph\.', '') -replace 'AuthenticationMethod$', '' } | Where-Object { $_ } | Sort-Object -Unique)

            $results.Add([PSCustomObject]@{
                    Name  = If ([string]::IsNullOrWhiteSpace("$($user.userPrincipalName)")) { $userId } Else { "$($user.userPrincipalName)" }
                    Prop  = [PSCustomObject]@{
                        'DisplayName'       = "$($user.displayName)"
                        'IsAdmin'           = [string]$isAdmin
                        'Roles'             = If ($isAdmin) { (@($adminRoles[$userId].Keys | Sort-Object) -join ', ') } Else { 'None' }
                        'Licensed'          = [string](@($user.assignedLicenses).Count -gt 0)
                        'RegisteredMethods' = If ($registered.Count -gt 0) { $registered -join ', ' } Else { 'None' }
                    }
                    State = ''
                })
        }

        If ($results.Count -eq 0) { Return $null }

        $sorted = @($results | Sort-Object -Property @{ Expression = { $_.Prop.IsAdmin -eq 'True' }; Descending = $true }, @{ Expression = { $_.Name }; Descending = $false })
        $finding.AffectedObjects.AddRange($sorted)

        If (@($finding.AffectedObjects).Count -gt 0) { Return $finding }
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Throw
    }
}

Return Inspect-PasskeyRegistrationCoverage
