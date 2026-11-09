$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AADUsers {
    Try {
        $allUsers = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/Users")
        if ($null -ne $query.Value) { $allUsers.AddRange($query.Value) }

        while ($null -ne $query.'@odata.nextlink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            if ($null -ne $query.Value) { $allUsers.AddRange($query.Value) }
        }

        $allUsers | ConvertTo-Json -Depth 5 | Out-File (Join-Path @($out_path) 'AllUsersExport.json')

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

        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*") {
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

        $finding.AffectedObjects = $stats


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

Return Inspect-AADUsers
