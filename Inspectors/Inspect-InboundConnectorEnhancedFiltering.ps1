$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Format-EnhancedFilteringValue {
    Param ($Value)

    $items = @($Value) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object {
        ("$_" -replace '^smtp:', '') -replace ';\d+$', ''
    }

    If (@($items).Count -eq 0) { Return 'None' }

    Return (@($items) -join ', ')
}

Function Inspect-InboundConnectorEnhancedFiltering {
    Try {
        $connectors = @(Get-InboundConnector)

        If ($connectors.Count -eq 0) { Return $null }

        $relayed = @($connectors | Where-Object {
                (Format-EnhancedFilteringValue $_.SenderIPAddresses) -ne 'None' -or "$($_.ConnectorType)" -eq 'OnPremises'
            })

        If ($relayed.Count -eq 0) { Return $null }

        $flagged = [System.Collections.Generic.List[Object]]::new()
        $observed = [System.Collections.Generic.List[String]]::new()

        ForEach ($connector in $relayed) {
            $issues = [System.Collections.Generic.List[String]]::new()

            $skipIps = Format-EnhancedFilteringValue $connector.EFSkipIPs
            $efUsers = Format-EnhancedFilteringValue $connector.EFUsers

            If ($connector.EFSkipLastIP -ne $true -and $skipIps -eq 'None') {
                $issues.Add('EnhancedFilteringDisabled')
            }

            If ($efUsers -ne 'None') {
                $issues.Add('EnhancedFilteringPartialRecipients')
            }

            If ($issues.Count -eq 0) { Continue }

            ForEach ($issue in $issues) {
                If (-not $observed.Contains($issue)) { $observed.Add($issue) }
            }

            $flagged.Add([PSCustomObject]@{
                    Name  = "$($connector.Name)"
                    Prop  = [PSCustomObject]@{
                        'Detected Conditions' = (@($issues) -join ', ')
                        'Connector Type'      = "$($connector.ConnectorType)"
                        'Connector Source'    = "$($connector.ConnectorSource)"
                        'Enabled'             = "$($connector.Enabled)"
                        'Sender Domains'      = (Format-EnhancedFilteringValue $connector.SenderDomains)
                        'Sender IP Addresses' = (Format-EnhancedFilteringValue $connector.SenderIPAddresses)
                        'EFSkipLastIP'        = "$($connector.EFSkipLastIP)"
                        'EFSkipIPs'           = $skipIps
                        'EFUsers'             = $(If ($efUsers -eq 'None') { 'All recipients (default)' } Else { $efUsers })
                        'Created'             = "$($connector.WhenCreated)"
                        'Last Modified'       = "$($connector.WhenChanged)"
                    }
                    State = ''
                })
        }

        If ($flagged.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $flagged

        $precedence = @('EnhancedFilteringDisabled', 'EnhancedFilteringPartialRecipients')

        $key = @($precedence | Where-Object { $observed.Contains($_) })[0]

        $matched = @($flagged | Where-Object { (@($_.Prop.'Detected Conditions' -split ', ')) -contains $key })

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

return Inspect-InboundConnectorEnhancedFiltering
