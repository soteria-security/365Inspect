$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-AADUsers {
    Try {
        $allUsers = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/Users")
        if ($null -ne $query.Value) { $allUsers.AddRange($query.Value) }

        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            if ($null -ne $query.Value) { $allUsers.AddRange($query.Value) }
        }

        $allUsers | ConvertTo-Json -Depth 5 | Out-File (Join-Path $global:deliverables_path 'AllUsersExport.json')

        Function Inspect-StaleAccts {
            $staleAccts = [System.Collections.Generic.List[Object]]::new()

            $date = ((Get-Date).AddDays(-30) | Get-Date -Format yyyy-MM-dd) + "T00:00:00Z"

            $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=signinActivity/lastSignInDateTime le $date&`$select=displayName,mail,userType,signinActivity" -ErrorAction Stop)

            if ($null -ne $query.Value) { $staleAccts.AddRange($query.Value) }

            while ($null -ne $query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $staleAccts.AddRange($query.Value) }
            }

            return ($staleAccts | Measure-Object).Count
        }

        # SOTERIA-VERIFIED 2026-10-20: resolved through the shared rule table. The former
        # -match "AAD_PREMIUM*" read /subscribedSkus raw and flattened every service plan, so a
        # cancelled or zero-seat subscription still counted as held and this inspector contradicted
        # every gated one in the same run. The rule table applies capabilityStatus and prepaidUnits.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        If ($licensed) {
            $staleAccts = Inspect-StaleAccts
        }
        Else {
            $staleAccts = "Tenant is not licensed to query this information."
        }

        Function Inspect-DeletedAccounts {
            $deletedAccts = [System.Collections.Generic.List[Object]]::new()

            $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directory/deletedItems/microsoft.graph.user" -ErrorAction Stop)

            if ($null -ne $query.Value) { $deletedAccts.AddRange($query.Value) }

            while ($null -ne $query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $deletedAccts.AddRange($query.Value) }
            }

            return ($deletedAccts | Measure-Object).Count
        }

        $deleted = Inspect-DeletedAccounts

        $stats = [System.Collections.Generic.List[Object]]::new()

        $stats.Add("Total number of user accounts: $(($allUsers | Measure-Object).Count )")
        $stats.Add("Total number of active accounts: $((($allUsers | Where-Object {$_.accountEnabled -eq $true}) | Measure-Object).Count)")
        If ((($allUsers | Where-Object { $_.onPremisesSyncEnabled -eq $true }) | Measure-Object).Count -gt 0) {
            $stats.Add("Number of accounts synchronized from Active Directory: $((($allUsers | Where-Object {$_.onPremisesSyncEnabled -eq $true}) | Measure-Object).Count)")
        }
        If ((($allUsers | Where-Object { $_.userType -eq 'Member' }) | Measure-Object).Count -gt 0) {
            $stats.Add("Total number of organization member accounts: $((($allUsers | Where-Object {$_.userType -eq 'Member'}) | Measure-Object).Count)")
        }
        If ((($allUsers | Where-Object { $_.isManagementRestricted -eq $true }) | Measure-Object).Count -gt 0) {
            $stats.Add("Total number of Guest accounts: $((($allUsers | Where-Object {$_.userType -eq 'Guest'}) | Measure-Object).Count)")
        }
        If ((($allUsers | Where-Object { $_.isManagementRestricted -eq $true }) | Measure-Object).Count -gt 0) {
            $stats.Add("Total members of Restricted Management Administrative Units: $((($allUsers | Where-Object {$_.isManagementRestricted -eq $true}) | Measure-Object).Count)")
        }
        If ((($allUsers | Where-Object { ($_.assignedLicenses | Measure-Object).count -eq 0 }) | Measure-Object).Count -gt 0) {
            $stats.Add("Total number of unlicensed accounts: $((($allUsers | Where-Object {($_.assignedLicenses | Measure-Object).count -eq 0}) | Measure-Object).Count)")
        }
        If (($staleAccts -ne 'Tenant is not licensed to query this information.') -and ($staleAccts -gt 0)) {
            $stats.Add("Total number of stale accounts: $($staleAccts)")
        }
        If ((($allUsers | Where-Object { $_.isResourceAccount -eq $true }) | Measure-Object).Count -gt 0) {
            $stats.Add("Total number of Resource accounts: $((($allUsers | Where-Object {$_.isResourceAccount -eq $true}) | Measure-Object).Count)")
        }
        If ($deleted -gt 0) {
            $stats.Add("Total number of deleted user accounts $($deleted)")
        }

        If ($staleAccts -eq 'Tenant is not licensed to query this information.') {
            $discriminator = 'StaleCheckUnavailable'
        }
        ElseIf ($staleAccts -gt 0) {
            $discriminator = 'StaleAccountsFound'
        }
        Else {
            $discriminator = 'MetricsCollected'
        }

        $finding.AffectedObjects = $stats

        If ($discriminator -in @('MetricsCollected', 'StaleCheckUnavailable')) { Return $null }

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

Return Inspect-AADUsers
