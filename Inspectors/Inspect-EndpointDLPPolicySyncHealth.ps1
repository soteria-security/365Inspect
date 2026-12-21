$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-EndpointDLPPolicySyncHealth {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Purview Endpoint DLP' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Purview Endpoint DLP'
                        'Recommendation'  = "Acquire $('Microsoft Purview Endpoint DLP') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Purview Endpoint DLP'
            Return $finding
        }
        $staleDays = 7
        $staleThreshold = (Get-Date).AddDays(-$staleDays)

        $uri = "https://$(@($global:graphURI))/v1.0/deviceManagement/managedDevices?`$filter=(operatingSystem eq 'Windows' or operatingSystem eq 'macOS')&`$select=id,deviceName,operatingSystem,osVersion,userPrincipalName,lastSyncDateTime,complianceState,managementState"
        $devices = [System.Collections.Generic.List[Object]]::new()
        Try {
            $resp = Invoke-MgGraphRequest -Uri $uri -Method GET -ErrorAction Stop
            if ($resp.value) { $devices.AddRange($resp.value) }
            $nextLink = $resp.'@odata.nextLink'
            while ($nextLink) {
                $resp = Invoke-MgGraphRequest -Uri $nextLink -Method GET -ErrorAction Stop
                if ($resp.value) { $devices.AddRange($resp.value) }
                $nextLink = $resp.'@odata.nextLink'
            }
        } Catch { Return $null }

        if ($devices.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($device in $devices) {
            $lastSync = $null
            $syncAge = $null
            $errorMark = $Error.Count
            Try {
                if ($device.lastSyncDateTime -and $device.lastSyncDateTime -ne '0001-01-01T00:00:00Z') {
                    $lastSync = [datetime]$device.lastSyncDateTime
                    $syncAge = [int](((Get-Date) - $lastSync).TotalDays)
                }
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            $isStale = ($null -eq $lastSync) -or ($lastSync -lt $staleThreshold)
            if ($isStale) {
                $upn = if ($device.userPrincipalName) { $device.userPrincipalName } else { 'Unknown' }
                $rows.Add([PSCustomObject]@{
                    Name  = $device.deviceName
                    Prop  = [PSCustomObject]@{
                        'DeviceName'        = $device.deviceName
                        'OperatingSystem'   = $device.operatingSystem
                        'OSVersion'         = if ($device.osVersion) { $device.osVersion } else { 'Unknown' }
                        'UserPrincipalName' = $upn
                        'LastSyncDate'      = if ($lastSync) { $lastSync.ToString('yyyy-MM-dd') } else { 'Never / Unknown' }
                        'DaysSinceSync'     = if ($null -eq $syncAge) { 'Unknown' } else { [string]$syncAge }
                        'ComplianceState'   = if ($device.complianceState) { $device.complianceState } else { 'Unknown' }
                        'DLPSyncRisk'       = 'Endpoint DLP policy delivery may be stale or failing on this device'
                        'Action'            = 'Initiate manual Intune sync; verify Endpoint DLP onboarding in Purview compliance portal'
                    }
                    State = ''
                })
            }
        }

        if ($rows.Count -gt 0) {
            $totalCount = $devices.Count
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

Return Inspect-EndpointDLPPolicySyncHealth
