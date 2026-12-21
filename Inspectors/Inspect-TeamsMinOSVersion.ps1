$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-TeamsMinOSVersion {
    Try {
        # SOTERIA-VERIFIED 2026-10-21: the Intune service rejects a deviceManagement read on a
        # tenant with no Intune entitlement, and the refusal arrives as a Graph 401 wrapping an
        # Intune "Forbidden" body carrying no licence wording, so Test-LicenseBlockedError cannot
        # classify it and the inspector surfaced as Errored and dropped out of the score. The
        # catalogue answers the licensing question before the call, which a 401 cannot: widening
        # the classifier instead would mask a genuine missing permission.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1'
                        'Recommendation'  = "Acquire $('Microsoft Intune Plan 1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
            Return $finding
        }

        $deadline = [datetime]"2026-07-15"
        $daysUntilDeadline = [int](($deadline - (Get-Date)).TotalDays)

        $uri = "https://$(@($global:graphURI))/v1.0/deviceManagement/managedDevices?`$filter=operatingSystem eq 'macOS'&`$select=id,deviceName,operatingSystem,osVersion,userPrincipalName,managedDeviceOwnerType,complianceState"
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
            $osVer = if ($device.osVersion) { $device.osVersion } else { '' }
            if ($osVer -match '^13\.') {
                $upn = if ($device.userPrincipalName) { $device.userPrincipalName } else { 'Unknown' }
                $rows.Add([PSCustomObject]@{
                    Name  = $device.deviceName
                    Prop  = [PSCustomObject]@{
                        'DeviceName'        = $device.deviceName
                        'macOSVersion'      = $osVer
                        'UserPrincipalName' = $upn
                        'OwnerType'         = if ($device.managedDeviceOwnerType) { $device.managedDeviceOwnerType } else { 'Unknown' }
                        'ComplianceState'   = if ($device.complianceState) { $device.complianceState } else { 'Unknown' }
                        'BlockingDeadline'  = $deadline.ToString('yyyy-MM-dd')
                        'DaysRemaining'     = if ($daysUntilDeadline -gt 0) { "$daysUntilDeadline days until Teams blocked" } else { 'DEADLINE PASSED - Teams already blocked' }
                        'Action'            = 'Blocking began mid-July 2026. Upgrade affected devices to macOS 14 (Sonoma) or later'
                    }
                    State = ''
                })
            }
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

Return Inspect-TeamsMinOSVersion
