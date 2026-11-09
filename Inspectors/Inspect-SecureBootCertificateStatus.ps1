$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SecureBootCertificateStatus {
    Try {
        # managedDevice has no 'secureBootEnabled' property. Secure Boot state is reported via Device Health
        # Attestation: deviceHealthAttestationState.secureBoot (String, 'Enabled'/'Disabled'; empty when the
        # device has not reported DHA telemetry). Windows is filtered client-side because the operatingSystem
        # $filter on managedDevices is unreliable.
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
            $isEnabled = (-not [string]::IsNullOrWhiteSpace($sb)) -and ($sb.Trim() -ieq 'Enabled')

            if (-not $isEnabled) {
                $rows.Add([PSCustomObject]@{
                    Name  = $device.deviceName
                    Prop  = [PSCustomObject]@{
                        'DeviceName'        = $device.deviceName
                        'OSVersion'         = if ($device.osVersion) { $device.osVersion } else { 'Unknown' }
                        'UserPrincipalName' = if ($device.userPrincipalName) { $device.userPrincipalName } else { 'Device Account' }
                        'SecureBoot'        = if ([string]::IsNullOrWhiteSpace($sb)) { 'Not Reported' } else { $sb }
                        'Action'            = 'Enable Secure Boot in UEFI/BIOS firmware settings or assess device for hardware refresh'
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

Return Inspect-SecureBootCertificateStatus
