$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Get-ConnectorConflictDomain {
    Param ($Value)

    $items = @($Value) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object {
        ((("$_" -replace '^smtp:', '') -replace ';\d+$', '')).Trim().ToLowerInvariant()
    }

    Return @($items)
}

Function Inspect-ExchangeConnectorConflicts {
    Try {
        $connectors = @(Get-InboundConnector)

        If ($connectors.Count -eq 0) { Return $null }

        $partners = @($connectors | Where-Object { "$($_.ConnectorType)" -eq 'Partner' })

        $flagged = [System.Collections.Generic.List[Object]]::new()
        $observed = [System.Collections.Generic.List[String]]::new()

        ForEach ($connector in $partners) {
            $hasIp = (@(Get-ConnectorConflictDomain $connector.SenderIPAddresses).Count -gt 0)
            $hasCert = ("$($connector.TlsSenderCertificateName)".Trim() -ne '')

            If (-not ($hasIp -and $hasCert)) { Continue }

            If (-not $observed.Contains('MixedRestrictionConnector')) { $observed.Add('MixedRestrictionConnector') }

            $flagged.Add([PSCustomObject]@{
                    Name  = "Connector: $($connector.Name)"
                    Prop  = [PSCustomObject]@{
                        'Conflict'                     = 'MixedRestrictionConnector'
                        'Detail'                       = 'Source IP restriction and TLS certificate name are configured on the same Partner connector.'
                        'Sender Domains'               = $(If (@(Get-ConnectorConflictDomain $connector.SenderDomains).Count -eq 0) { 'None' } Else { (@(Get-ConnectorConflictDomain $connector.SenderDomains) -join ', ') })
                        'Sender IP Addresses'          = (@(Get-ConnectorConflictDomain $connector.SenderIPAddresses) -join ', ')
                        'TlsSenderCertificateName'     = "$($connector.TlsSenderCertificateName)"
                        'RestrictDomainsToIPAddresses' = "$($connector.RestrictDomainsToIPAddresses)"
                        'RestrictDomainsToCertificate' = "$($connector.RestrictDomainsToCertificate)"
                        'Enabled'                      = "$($connector.Enabled)"
                        'Last Modified'                = "$($connector.WhenChanged)"
                    }
                    State = ''
                })
        }

        $domainMap = @{}

        ForEach ($connector in $partners) {
            ForEach ($domain in (Get-ConnectorConflictDomain $connector.SenderDomains)) {
                If (-not $domainMap.ContainsKey($domain)) {
                    $domainMap[$domain] = [System.Collections.Generic.List[Object]]::new()
                }
                $domainMap[$domain].Add($connector)
            }
        }

        ForEach ($domain in @($domainMap.Keys | Sort-Object)) {
            $claimants = @($domainMap[$domain])

            If ($claimants.Count -lt 2) { Continue }

            $restricting = @($claimants | Where-Object { $_.RestrictDomainsToIPAddresses -eq $true -or $_.RestrictDomainsToCertificate -eq $true })
            $permitting = @($claimants | Where-Object { $_.RestrictDomainsToIPAddresses -ne $true -and $_.RestrictDomainsToCertificate -ne $true })

            If ($restricting.Count -eq 0 -or $permitting.Count -eq 0) { Continue }

            If (-not $observed.Contains('ShadowedAllowConnector')) { $observed.Add('ShadowedAllowConnector') }

            $flagged.Add([PSCustomObject]@{
                    Name  = "Sender domain: $domain"
                    Prop  = [PSCustomObject]@{
                        'Conflict'               = 'ShadowedAllowConnector'
                        'Detail'                 = 'This sender domain is claimed by both a restricted and an unrestricted Partner connector. The restricting connector takes precedence.'
                        'Restricting Connectors' = (@($restricting | ForEach-Object { "$($_.Name)" }) -join ', ')
                        'Unrestricted Connectors' = (@($permitting | ForEach-Object { "$($_.Name)" }) -join ', ')
                        'Total Claimants'        = "$($claimants.Count)"
                    }
                    State = ''
                })
        }

        If ($flagged.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $flagged

        $precedence = @('ShadowedAllowConnector', 'MixedRestrictionConnector')

        $key = @($precedence | Where-Object { $observed.Contains($_) })[0]

        $matched = @($flagged | Where-Object { "$($_.Prop.Conflict)" -eq $key })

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

return Inspect-ExchangeConnectorConflicts
