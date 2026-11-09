$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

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
                    Ownership    = $device.deviceOwnership
                    Manufacturer = $device.manufacturer
                    Model        = $device.Model
                    OS           = $device.operatingSystem
                    JoinProfile  = $device.profileType
                    TrustType    = $device.trustType
                    Managed      = $device.managementType
                }
                State = ''
            }

            $results.Add($result)
        }

        $results | ConvertTo-Json -Depth 10 | Out-File (Join-Path $path 'StaleRegisteredDevices.json')

        $finding.AffectedObjects = $results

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

Return Inspect-StaleRegisteredDevices
