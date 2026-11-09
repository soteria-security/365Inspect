$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-BrowserAIUsage {
    Try {
        # POST /security/runHuntingQuery is v1.0, least privilege ThreatHunting.Read.All for both
        # delegated and application schemes. Available in Global, USGov L4 and USGov L5 (DOD);
        # NOT available in China operated by 21Vianet.
        # https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery
        $huntingUri = "https://$(@($global:graphURI))/v1.0/security/runHuntingQuery"
        $lookbackDays = 30

        # Consumer and enterprise generative AI service domains. Non-exhaustive and intended to be
        # extended per engagement. Matching is on RemoteUrl, so a domain listed here is matched as
        # a substring and subdomains are covered.
        $aiDomains = @(
            'chatgpt.com', 'chat.openai.com', 'openai.com', 'claude.ai', 'anthropic.com',
            'gemini.google.com', 'bard.google.com', 'copilot.microsoft.com', 'perplexity.ai',
            'poe.com', 'huggingface.co', 'mistral.ai', 'cohere.com', 'character.ai',
            'midjourney.com', 'stability.ai', 'runwayml.com', 'elevenlabs.io',
            'jasper.ai', 'copy.ai', 'writesonic.com', 'quillbot.com', 'grammarly.com',
            'notion.so', 'gamma.app', 'otter.ai', 'fireflies.ai', 'tldv.io', 'read.ai',
            'deepseek.com', 'moonshot.cn', 'x.ai', 'groq.com', 'together.ai',
            'replicate.com', 'lovable.dev', 'cursor.com', 'codeium.com', 'tabnine.com'
        )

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
                    }
                    State = ''
                })
            Return $finding
        }

        $domainList = ($aiDomains | ForEach-Object { '"' + $_ + '"' }) -join ','
        $query = "DeviceNetworkEvents " +
                 "| where Timestamp > ago(${lookbackDays}d) " +
                 "| where isnotempty(RemoteUrl) and RemoteUrl has_any ($domainList) " +
                 "| extend Service = tostring(parse_url(strcat('https://', replace_string(RemoteUrl, 'https://', ''))).Host) " +
                 "| summarize Devices=dcount(DeviceId), Accounts=dcount(InitiatingProcessAccountUpn), Connections=count(), LastSeen=max(Timestamp) by Service " +
                 "| sort by Devices desc"

        $body = [PSCustomObject]@{ Query = $query; Timespan = "P${lookbackDays}D" } | ConvertTo-Json -Compress

        $results = @()
        Try {
            $response = Invoke-GraphRequest -Method POST -Uri $huntingUri -Body $body -ContentType 'application/json'
            if ($null -ne $response.results) { $results = @($response.results) }
        }
        Catch {
            $msg = "$($_.Exception.Message)"
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Advanced hunting API'
                    Prop  = [PSCustomObject]@{
                        'Status'             = 'Unreachable'
                        'Endpoint'           = 'POST /security/runHuntingQuery'
                        'RequiredPermission' = 'ThreatHunting.Read.All (application)'
                        'RequiredLicense'    = 'Microsoft Defender for Endpoint Plan 2 or Microsoft Defender XDR'
                        'Response'           = $msg
                    }
                    State = ''
                })
            Return $finding
        }

        if ($results.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $totalDevices = 0
        $totalAccounts = 0

        foreach ($r in $results) {
            $service = if ($null -ne $r.Service) { "$($r.Service)" } else { "$($r.service)" }
            if ([string]::IsNullOrWhiteSpace($service)) { continue }
            $devices = if ($null -ne $r.Devices) { [int]$r.Devices } elseif ($null -ne $r.devices) { [int]$r.devices } else { 0 }
            $accounts = if ($null -ne $r.Accounts) { [int]$r.Accounts } elseif ($null -ne $r.accounts) { [int]$r.accounts } else { 0 }
            $connections = if ($null -ne $r.Connections) { [int]$r.Connections } elseif ($null -ne $r.connections) { [int]$r.connections } else { 0 }
            $lastSeen = if ($null -ne $r.LastSeen) { "$($r.LastSeen)" } else { "$($r.lastSeen)" }

            if ($devices -gt $totalDevices) { $totalDevices = $devices }
            if ($accounts -gt $totalAccounts) { $totalAccounts = $accounts }

            $rows.Add([PSCustomObject]@{
                    Name  = $service
                    Prop  = [PSCustomObject]@{
                        'Distinct Devices'  = $devices
                        'Distinct Accounts' = $accounts
                        'Connections'       = $connections
                        'Last Seen'         = if ([string]::IsNullOrWhiteSpace($lastSeen)) { 'Unknown' } else { $lastSeen }
                        'Window'            = "$lookbackDays days"
                        'Action'            = 'Compare against the approved AI tool list, then sanction with a data-handling review or block via web content filtering'
                    }
                    State = ''
                })
        }

        if ($rows.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $rows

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

Return Inspect-BrowserAIUsage
