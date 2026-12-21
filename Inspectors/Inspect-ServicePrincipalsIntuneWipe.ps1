$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = $global:deliverables_path

Function Inspect-ServicePrincipalsIntuneWipe {
    Try {
        $MicrosoftGraphAppId = "00000003-0000-0000-c000-000000000000"

        $FlaggedPermissions = @{
            "DeviceManagementManagedDevices.PrivilegedOperations.All" = "Critical"
            "DeviceManagementManagedDevices.ReadWrite.All"            = "High"
        }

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

        Function Inspect-RiskLevel {
            param([string[]]$Risks)

            if ($Risks -contains "Critical") { return "Critical" }
            if ($Risks -contains "High") { return "High" }
            return "Medium"
        }

        $graphSP = Invoke-MgGraphRequest -Method GET -Uri "/beta/servicePrincipals?`$filter=appId eq '$MicrosoftGraphAppId'"
        $graphSP = $graphSP.value | Select-Object -First 1

        if (-not $graphSP) {
            Write-Host "[!] Could not resolve Microsoft Graph service principal. Aborting." -ForegroundColor Red
            Return $null
        }

        $AppRoleLookup = @{}
        $DelegatedLookup = @{}

        foreach ($role in $graphSP.appRoles) {
            $AppRoleLookup[$role.id] = $role.value
        }

        foreach ($scope in $graphSP.oauth2PermissionScopes) {
            $DelegatedLookup[$scope.id] = $scope.value
        }

        $Results = [System.Collections.Generic.List[object]]::new()

        # ================= APPLICATION PERMISSIONS =================
        # App role assignments grant application permissions (no user context).
        # These are the highest risk as they can be exercised autonomously.

        Write-Host "[*] Fetching application permission grants (appRoleAssignments) for Microsoft Graph..." -ForegroundColor Cyan

        $appRoleAssignments = Invoke-PagedGraphRequest -Uri "/beta/servicePrincipals/$($graphSP.id)/appRoleAssignedTo"

        foreach ($grant in $appRoleAssignments) {

            $permName = $AppRoleLookup[$grant.appRoleId]
            if (-not $permName -or -not $FlaggedPermissions.ContainsKey($permName)) { continue }

            $risk = $FlaggedPermissions[$permName]

            Write-Host "  [!] Application permission '$permName' granted to '$($grant.principalDisplayName)' [$($grant.principalType)]" -ForegroundColor Red

            $spDetails = $null
            $errorMark = $Error.Count
            try {
                $spDetails = Invoke-MgGraphRequest -Method GET -Uri "/beta/servicePrincipals/$($grant.principalId)"
            }
            catch {
                Write-Host "    [!] Could not fetch SP details for $($grant.principalId)" -ForegroundColor Yellow
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            $spType = if ($spDetails) {
                switch ($spDetails.servicePrincipalType) {
                    "Application" { "App Registration / Enterprise App" }
                    "ManagedIdentity" { "Managed Identity" }
                    "Legacy" { "Legacy Application" }
                    default { $spDetails.servicePrincipalType }
                }
            }
            else { "Unknown" }

            $Results.Add([PSCustomObject]@{
                    Identity       = "$($grant.principalDisplayName) ($($grant.principalId))"
                    Permission     = $permName
                    PermissionType = "Application"
                    GrantType      = "AppRoleAssignment"
                    SPType         = $spType
                    AppId          = $spDetails.appId
                    AdminConsent   = "Yes"
                    RiskLevel      = $risk
                })
        }

        # ================= DELEGATED PERMISSIONS =================
        # OAuth2 permission grants grant delegated permissions (act on behalf of a user).
        # Scope grants where consentType is "AllPrincipals" mean any user in the tenant
        # can consent - flag these regardless of individual user grants.

        Write-Host "[*] Fetching delegated permission grants (oauth2PermissionGrants) for Microsoft Graph..." -ForegroundColor Cyan

        $delegatedGrants = Invoke-PagedGraphRequest -Uri "/beta/oauth2PermissionGrants?`$filter=resourceId eq '$($graphSP.id)'"

        foreach ($grant in $delegatedGrants) {

            # Scope is a space-delimited string of permission names
            $scopes = $grant.scope -split ' ' | Where-Object { $_ }

            $matchedScopes = $scopes | Where-Object { $FlaggedPermissions.ContainsKey($_) }
            if (-not $matchedScopes) { continue }

            # Fetch the client SP details
            $clientSP = $null
            $errorMark2 = $Error.Count
            try {
                $clientSP = Invoke-MgGraphRequest -Method GET -Uri "/beta/servicePrincipals/$($grant.clientId)"
            }
            catch {
                Write-Host "    [!] Could not fetch client SP details for $($grant.clientId)" -ForegroundColor Yellow
                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
            }

            $spType = if ($clientSP) {
                switch ($clientSP.servicePrincipalType) {
                    "Application" { "App Registration / Enterprise App" }
                    "ManagedIdentity" { "Managed Identity" }
                    "Legacy" { "Legacy Application" }
                    default { $clientSP.servicePrincipalType }
                }
            }
            else { "Unknown" }

            $consentType = if ($grant.consentType -eq "AllPrincipals") { "Tenant-Wide (AllPrincipals)" } else { "Per-User" }
            $adminConsent = if ($grant.consentType -eq "AllPrincipals") { "Yes" } else { "No" }
            $displayName = if ($clientSP) { $clientSP.displayName } else { $grant.clientId }

            foreach ($scopeName in $matchedScopes) {
                $risk = $FlaggedPermissions[$scopeName]

                $Results.Add([PSCustomObject]@{
                        Identity       = "$displayName ($($grant.clientId))"
                        Permission     = $scopeName
                        PermissionType = "Delegated"
                        GrantType      = $consentType
                        SPType         = $spType
                        AppId          = $clientSP.appId
                        AdminConsent   = $adminConsent
                        RiskLevel      = $risk
                    })
            }
        }

        if ($Results.Count -ne 0) {
            $allRisks = $Results | ForEach-Object { $_.RiskLevel }
            $appPermResults = $Results | Where-Object { $_.PermissionType -eq "Application" }

            $dynamicRiskRating = if ($appPermResults -and ($appPermResults.RiskLevel -contains "Critical")) {
                "Critical"
            }
            elseif ($appPermResults) {
                "High"
            }
            elseif ($allRisks -contains "Critical") {
                # Delegated privileged-operations grant - requires user context to exercise
                "High"
            }
            else {
                # Delegated ReadWrite grants only
                "Medium"
            }

            $sorted = $Results | Sort-Object @{
                Expression = {
                    switch ($_.RiskLevel) {
                        "Critical" { 0 }
                        "High" { 1 }
                        "Medium" { 2 }
                        default { 3 }
                    }
                }
            }, PermissionType

            $sorted | Export-Excel -Path (Join-Path $path 'Intune_Graph_Wipe_Permissions.xlsx') -TableName "GraphWipePermissions" -TableStyle Medium16 -AutoFilter -AutoSize
            $sorted | ConvertTo-Json -Depth 5 | Out-File (Join-Path $path 'Intune_Graph_Wipe_Permissions.json')

            $reportObjects = $sorted | ForEach-Object {
                [PSCustomObject]@{
                    Name  = $_.Identity
                    Prop  = @{
                        Permission     = $_.Permission
                        PermissionType = $_.PermissionType
                        GrantType      = $_.GrantType
                        SPType         = $_.SPType
                        AdminConsent   = $_.AdminConsent
                        RiskLevel      = $_.RiskLevel
                    }
                    State = $_.RiskLevel
                }
            }
        }

        If ($sorted) {
            $finding.AffectedObjects = $reportObjects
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

Return Inspect-ServicePrincipalsIntuneWipe
