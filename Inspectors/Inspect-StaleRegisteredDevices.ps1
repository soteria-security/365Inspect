$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-StaleRegisteredDevices {
    Try {
        $devices = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/devices" -ErrorAction Stop).Value

        $date = (Get-Date).AddDays(-90)

        $staleDevices = $devices | Where-Object { ($null -eq $_.approximateLastSignInDateTime) -or ([datetime]$_.approximateLastSignInDateTime -le $date) }

        $results = [System.Collections.Generic.List[Object]]::new()

        foreach ($device in $staleDevices) {
            $result = [PSCustomObject]@{
                Name  = $device.displayName
                Prop  = [PSCustomObject]@{
                    LastActive   = $device.approximateLastSignInDateTime
                    Ownership    = if ([string]::IsNullOrWhiteSpace($device.deviceOwnership)) { 'Unknown' } else { $device.deviceOwnership }
                    Manufacturer = if ([string]::IsNullOrWhiteSpace($device.manufacturer)) { 'Unknown' } else { $device.manufacturer }
                    Model        = if ([string]::IsNullOrWhiteSpace($device.Model)) { 'Unknown' } else { $device.Model }
                    OS           = $device.operatingSystem
                    JoinProfile  = $device.profileType
                    TrustType    = $device.trustType
                    Managed      = if ([string]::IsNullOrWhiteSpace($device.managementType)) { 'None' } else { $device.managementType }
                }
                State = ''
            }

            $results.Add($result)
        }

        $results | ConvertTo-Json -Depth 10 | Out-File (Join-Path $path 'StaleRegisteredDevices.json')

        $finding.AffectedObjects = $results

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

Return Inspect-StaleRegisteredDevices
