$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OrphanedOneDriveData {
    Try {
        [string]$organization = "$(@($global:tenantDomain))"
        [string]$clientID = (Get-MgContext).ClientId
        [string]$thumbprint = (Get-MgContext).CertificateThumbprint
        Connect-PnPOnline -Url "https://$(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))-admin.sharepoint.com" -ClientId $clientID -Thumbprint $thumbprint -Tenant $organization | Out-Null

        $spSites = (Get-PnPTenantSite -IncludeOneDriveSites | Where-Object { $_.url -like "*-my.sharepoint.com/personal/*" -and $_.StorageUsageCurrent -gt 0 })

        if (-not $spSites) { return }

        $graphBase = if ($global:graphURI) { $global:graphURI } else { 'graph.microsoft.com' }
        $ownerState = @{}
        $usersUri = "https://$graphBase/v1.0/users?`$select=userPrincipalName,accountEnabled,assignedLicenses&`$top=999"
        do {
            $userResp = Invoke-MgGraphRequest -Method GET -Uri $usersUri -ErrorAction Stop
            foreach ($u in $userResp.value) {
                $ownerState[($u.userPrincipalName.ToLower() -replace '[^a-z0-9-]', '_')] = [PSCustomObject]@{
                    Enabled  = ($u.accountEnabled -eq $true)
                    Licensed = ($u.assignedLicenses.Count -gt 0)
                }
            }
            $usersUri = $userResp.'@odata.nextLink'
        } while ($usersUri)

        $found = foreach ($site in $spSites) {
            $path  = (($site.Url -split '/personal/')[1]).TrimEnd('/').ToLower()
            $state = $ownerState[$path]

            $reason = $null
            if (-not $state)              { $reason = 'Owner deleted (no directory object)' }
            elseif (-not $state.Enabled)  { $reason = 'Owner account disabled' }
            elseif (-not $state.Licensed) { $reason = 'Owner unlicensed' }

            if ($reason) {
                [PSCustomObject]@{ Site = $site; Reason = $reason; StorageMB = [math]::Round($site.StorageUsageCurrent, 0) }
            }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($f in ($found | Sort-Object StorageMB -Descending)) {
            $rows.Add([PSCustomObject]@{
                Name  = $f.Site.Url
                Prop  = [PSCustomObject]@{
                    Reason         = $f.Reason
                    'Storage (MB)' = $f.StorageMB
                    Title          = $f.Site.Title
                }
                State = ''
            })
        }

        if ($rows.Count -gt 0) { $finding.AffectedObjects = $rows }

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

return Inspect-OrphanedOneDriveData
