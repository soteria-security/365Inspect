$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-TeamsExternalDomainAnomalies {
    Try {
        $tenantFedConfig = $null
        Try { $tenantFedConfig = Get-CsTenantFederationConfiguration -ErrorAction Stop } Catch { Return $null }

        $allowedDomains = @($tenantFedConfig.AllowedDomains | Where-Object { $_ })
        $allowFederatedUsers = $tenantFedConfig.AllowFederatedUsers

        if (-not $allowFederatedUsers) { Return $null }

        $uri = "https://$(@($global:graphURI))/v1.0/users?`$filter=userType eq 'Guest'&`$select=id,displayName,mail,userPrincipalName,createdDateTime,externalUserState"
        $guestUsers = [System.Collections.Generic.List[Object]]::new()
        Try {
            $resp = Invoke-MgGraphRequest -Uri $uri -Method GET -ErrorAction Stop
            if ($resp.value) { $guestUsers.AddRange($resp.value) }
            $nextLink = $resp.'@odata.nextLink'
            while ($nextLink) {
                $resp = Invoke-MgGraphRequest -Uri $nextLink -Method GET -ErrorAction Stop
                if ($resp.value) { $guestUsers.AddRange($resp.value) }
                $nextLink = $resp.'@odata.nextLink'
            }
        } Catch { Return $null }

        if ($guestUsers.Count -eq 0) { Return $null }

        $allowedDomainNames = @($allowedDomains | ForEach-Object { if ($_.Domain) { $_.Domain.ToLower() } elseif ($_ -is [string]) { $_.ToLower() } })

        $domainGroups = $guestUsers | Where-Object { $_.mail } | Group-Object { ($_.mail -split '@')[1].ToLower() }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($dg in $domainGroups) {
            $domain = $dg.Name
            $inAllowlist = $allowedDomainNames -contains $domain
            if (-not $inAllowlist -and $allowedDomainNames.Count -gt 0) {
                $pendingUsers = @($dg.Group | Where-Object { $_.externalUserState -ne 'Accepted' })
                $rows.Add([PSCustomObject]@{
                    Name  = $domain
                    Prop  = [PSCustomObject]@{
                        'ExternalDomain'        = $domain
                        'GuestCount'            = [string]$dg.Count
                        'PendingAcceptance'     = [string]$pendingUsers.Count
                        'InFederationAllowList' = 'No'
                        'FederationMode'        = if ($allowFederatedUsers) { 'AllowFederatedUsers=True' } else { 'Open/Public' }
                        'Action'                = 'Verify business justification; add to allow list or block domain'
                    }
                    State = ''
                })
            }
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }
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
        Return $null
    }
}

Return Inspect-TeamsExternalDomainAnomalies
