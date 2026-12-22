$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-EndofServiceDevices {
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

        $managedDevices = [System.Collections.ArrayList]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/managedDevices" -ErrorAction Stop)
        
        $managedDevices.AddRange(($query).Value) | Out-Null
        
        if ($query.'@odata.nextlink') {
            $request = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')" -ErrorAction Stop)
            $managedDevices.AddRange($request.Value) | Out-Null
            while ($null -ne $request.'@odata.nextlink') {
                $request = (Invoke-GraphRequest -Method GET -Uri "$($request.'@odata.nextlink')" -ErrorAction Stop)
                $managedDevices.AddRange($request.Value) | Out-Null
            }
        }

        $BuildLookup = @{
            "528"   = @{ Name = "Windows NT 3.1"; EndOfService = "2000-12-31" }
            "002"   = @{ Name = "Windows 3.11"; EndOfService = "2001-12-31" }
            "1381"  = @{ Name = "Windows NT 4.0"; EndOfService = "2004-06-30" }
            "1998"  = @{ Name = "Windows 98"; EndOfService = "2006-07-11" }
            "2195"  = @{ Name = "Windows 2000"; EndOfService = "2010-07-13" }
            "3000"  = @{ Name = "Windows Me"; EndOfService = "2006-07-11" }
            "2600"  = @{ Name = "Windows XP"; EndOfService = "2014-04-08" }
            "3790"  = @{ Name = "Windows Server 2003"; EndOfService = "2015-07-14" }
            "6002"  = @{ Name = "Windows Vista"; EndOfService = "2017-04-11" }
            "6003"  = @{ Name = "Windows Server 2008"; EndOfService = "2020-01-14" }
            "7601"  = @{ Name = "Windows Server 2008 R2"; EndOfService = "2020-01-14" }
            "9200"  = @{ Name = "Windows 8 / Server 2012"; EndOfService = "2023-10-10" }
            "9600"  = @{ Name = "Windows 8.1 / 2012 R2"; EndOfService = "2023-10-10" }
            "10240" = @{ Name = "Windows 10 1507"; EndOfService = "2017-05-09" }
            "10586" = @{ Name = "Windows 10 1511"; EndOfService = "2017-10-10" }
            "14393" = @{ Name = "Windows 10 1607 / Srv 16"; EndOfService = "2027-01-12" }
            "15063" = @{ Name = "Windows 10 1703"; EndOfService = "2018-10-09" }
            "16299" = @{ Name = "Windows 10 1709"; EndOfService = "2019-04-09" }
            "17134" = @{ Name = "Windows 10 1803"; EndOfService = "2019-11-12" }
            "17763" = @{ Name = "Windows 10 1809 / Srv 19"; EndOfService = "2029-01-09" }
            "18362" = @{ Name = "Windows 10 1903"; EndOfService = "2020-12-08" }
            "18363" = @{ Name = "Windows 10 1909"; EndOfService = "2021-05-11" }
            "19041" = @{ Name = "Windows 10 2004"; EndOfService = "2021-12-14" }
            "19042" = @{ Name = "Windows 10 20H2"; EndOfService = "2022-08-09" }
            "19043" = @{ Name = "Windows 10 21H1"; EndOfService = "2022-12-13" }
            "19044" = @{ Name = "Windows 10 21H2"; EndOfService = "2023-06-13" }
            "19045" = @{ Name = "Windows 10 22H2"; EndOfService = "2025-10-14" }
            "20348" = @{ Name = "Windows Server 2022"; EndOfService = "2031-10-14" }
            "22000" = @{ Name = "Windows 11 21H2"; EndOfService = "2023-10-10" }
            "22621" = @{ Name = "Windows 11 22H2"; EndOfService = "2024-10-08" }
            "22631" = @{ Name = "Windows 11 23H2"; EndOfService = "2025-11-11" }
            "26100" = @{ Name = "Windows 11 24H2 / Srv 25"; EndOfService = "2026-10-13" }
            "26200" = @{ Name = "Windows 11 25H2"; EndOfService = "2027-10-12" }
        }

        $managedDevices = $managedDevices | Where-Object { $_.operatingSystem -in @('Windows', 'macOS') }

        $results = [System.Collections.Generic.List[PSObject]]::new()
        $allAssets = [System.Collections.Generic.List[PSObject]]::new()

        foreach ($device in $managedDevices) {
            $osName = "Unknown"
            $isExpired = $false
            $eosDate = $null

            if ($device.operatingSystem -eq 'Windows') {
                $build = ($device.osVersion -split '\.')[2]

                if ($BuildLookup.ContainsKey($build)) {
                    $lookupEntry = $BuildLookup[$build]
                    $osName = $lookupEntry.Name
                    $eosDate = [datetime]$lookupEntry.EndOfService

                    if ((Get-Date) -gt $eosDate) {
                        $isExpired = $true
                    }
                }

            }
            elseif ($device.operatingSystem -eq 'macOS') {
                $osName = "macOS"
                $ver = ($device.osVersion -split ' ')[0]

                if ([version]$ver -lt [version]'11.7.5') {
                    $isExpired = $true
                }

                $eosDate = $null
            }

            $asset = [PSCustomObject]@{
                Name                 = $device.deviceName
                LastActive           = [string]$device.usersLoggedOn.lastLogOnDateTime
                Ownership            = $device.managedDeviceOwnerType
                Manufacturer         = $device.manufacturer
                Model                = $device.Model
                OS                   = $device.operatingSystem
                Build                = "$osName $($device.skuFamily)".Trim()
                EOSDate              = $eosDate
                ServiceLifeRemaining = if ($eosDate -and -not $isExpired) { "$(($eosDate - (Get-Date)).Days) days" } elseif ($isExpired) { 'Expired' } else { 'Unknown' }
                JoinProfile          = $device.joinType
                Managed              = $device.managementState
                Status               = if ($isExpired) { 'EOL' } else { 'Current' }
            }

            $allAssets.Add($asset) | Out-Null

            if ($isExpired) {
                $result = [PSCustomObject]@{
                    Name  = $device.deviceName
                    Prop  = [PSCustomObject]@{
                        LastActive   = [string]$device.usersLoggedOn.lastLogOnDateTime
                        Ownership    = $device.managedDeviceOwnerType
                        Manufacturer = $device.manufacturer
                        Model        = $device.Model
                        OS           = $device.operatingSystem
                        Build        = "$osName $($device.skuFamily)".Trim()
                        EOSDate      = $BuildLookup[$build].EndOfService
                        JoinProfile  = $device.joinType
                        Managed      = $device.managementState
                        Status       = 'EOL'
                    }
                    State = ''
                }

                $results.Add($result) | Out-Null
            }
        }

        If ($allAssets.count -gt 0) {
            $allAssets | Export-Excel -Path (Join-Path $path 'AllManagedDevices.xlsx') -AutoSize -WorksheetName "All Managed Devices" -TableName "AllManagedDevices"
        }

        If ($results.Count -gt 0) {
            $finding.AffectedObjects = $results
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

Return Inspect-EndofServiceDevices
