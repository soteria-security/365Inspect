$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-AIVisibilityCoverage {
    Try {
        # POST /security/runHuntingQuery is v1.0. Least-privilege permission is ThreatHunting.Read.All
        # for both delegated and application schemes; there is no higher-privileged alternative.
        # National clouds: Global, USGov L4 and USGov L5 (DOD) supported; 21Vianet is NOT.
        # https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery
        $huntingUri = "https://$(@($global:graphURI))/v1.0/security/runHuntingQuery"
        $lookbackDays = 7

        $unsupportedEndpoints = @('microsoftgraph.chinacloudapi.cn')
        $endpoint = "$(@($global:graphURI))".ToLower().Trim()
        if ($unsupportedEndpoints -contains $endpoint) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Advanced hunting API'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Not published for this national cloud'
                        'GraphEndpoint'   = $endpoint
                        'Endpoint'        = 'POST /security/runHuntingQuery'
                        'ApiAvailability' = 'Available in the global service, US Gov L4, and US Gov L5 (DOD); not available in China operated by 21Vianet'
                        'Consequence'     = 'Browser-based AI usage cannot be assessed through Microsoft Graph in this tenant'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement '' -Reason Cloud
            Return $finding
        }

        $query = "DeviceNetworkEvents | where Timestamp > ago(${lookbackDays}d) | summarize Devices=dcount(DeviceId), Events=count()"
        $body = [PSCustomObject]@{ Query = $query; Timespan = "P${lookbackDays}D" } | ConvertTo-Json -Compress

        $huntingReachable = $false
        $deviceCount = 0
        $eventCount = 0

        $errorMark = $Error.Count
        Try {
            $response = Invoke-GraphRequest -Method POST -Uri $huntingUri -Body $body -ContentType 'application/json'
            $huntingReachable = $true
            $row = @($response.results)[0]
            if ($null -ne $row) {
                if ($null -ne $row.Devices) { $deviceCount = [int]$row.Devices }
                elseif ($null -ne $row.devices) { $deviceCount = [int]$row.devices }
                if ($null -ne $row.Events) { $eventCount = [int]$row.Events }
                elseif ($null -ne $row.events) { $eventCount = [int]$row.events }
            }
        }
        Catch {
            $huntingReachable = $false
            $msg = "$($_.Exception.Message)"
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        if (-not $huntingReachable) {
            Return $null
        }

        $finding.AffectedObjects.Add([PSCustomObject]@{
                Name  = 'Endpoint network telemetry coverage'
                Prop  = [PSCustomObject]@{
                    'Advanced Hunting'     = 'Reachable'
                    'Telemetry Table'      = 'DeviceNetworkEvents'
                    'Window'               = "$lookbackDays days"
                    'Reporting Devices'    = $deviceCount
                    'Network Events'       = $eventCount
                    'What This Enables'    = 'Detection and investigation of browser traffic to AI services on onboarded devices only'
                    'What It Cannot Cover' = 'Unmanaged and personal devices, and any device not onboarded to Defender for Endpoint'
                }
                State = ''
            })

        Return $finding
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

Return Inspect-AIVisibilityCoverage
