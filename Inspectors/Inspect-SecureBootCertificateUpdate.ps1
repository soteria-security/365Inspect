$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SecureBootCertificateUpdate {
    Try {
        # Per-device Secure Boot CERTIFICATE-rollover status (MC1309552 / MC1315905) is NOT exposed by any
        # public Microsoft Graph API. The authoritative source is the Windows Autopatch "Secure Boot status"
        # report (Reports > Windows Autopatch > Windows quality updates > Reports tab), served by a separate
        # Autopatch reporting backend (services.autopatch.microsoft.com), not Graph, and portal-only — there
        # is no documented exportJobs reportName or REST endpoint for it (verified 2026-06 against the Graph
        # report catalog and the Autopatch report doc). This inspector therefore surfaces Windows devices
        # that HAVE Secure Boot enabled (via Device Health Attestation) as advisory, directing the admin to
        # that report for per-device certificate status, confidence level, and trust configuration. Windows
        # is filtered client-side because the operatingSystem $filter on managedDevices is unreliable.

        $uri = "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?`$select=id,deviceName,operatingSystem,osVersion,userPrincipalName,deviceHealthAttestationState"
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
            if ($device.operatingSystem -ne 'Windows') { continue }

            $sb = $device.deviceHealthAttestationState.secureBoot
            if ((-not [string]::IsNullOrWhiteSpace($sb)) -and ($sb.Trim() -ieq 'Enabled')) {
                $rows.Add([PSCustomObject]@{
                    Name  = $device.deviceName
                    Prop  = [PSCustomObject]@{
                        'DeviceName'        = $device.deviceName
                        'OSVersion'         = if ($device.osVersion) { $device.osVersion } else { 'Unknown' }
                        'UserPrincipalName' = if ($device.userPrincipalName) { $device.userPrincipalName } else { 'Device Account' }
                        'SecureBoot'        = 'Enabled'
                        'CertificateStatus' = 'Not available via Graph — review Autopatch Secure Boot Status Report'
                        'Action'            = 'Reports > Windows Autopatch > Windows quality updates > Reports tab > Secure Boot status'
                    }
                    State = ''
                })
            }
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-SecureBootCertificateUpdate
