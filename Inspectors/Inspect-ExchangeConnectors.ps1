$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-ExchangeConnectors {
    Try {
        $inbound = Get-InboundConnector

        $outbound = Get-OutboundConnector

        $testMode = Get-OutboundConnector -IncludeTestModeConnectors $true

        $connectors = [System.Collections.Generic.List[Object]]::new()
        $results = [System.Collections.Generic.List[Object]]::new()

        If ($inbound.count -gt 0) {
            $connectors.AddRange($inbound)
        }

        If ($outbound.count -gt 0) {
            $connectors.AddRange($outbound)
        }

        If ($testMode.count -gt 0) {
            $connectors.AddRange($testMode)
        }

        If ($connectors.count -gt 0) {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path (Join-Path $path 'Exchange') 'Exchange-Connectors')

            ForEach ($connector in $connectors) {
                $name = $connector.Name

                $pattern = '[\\\[\]\{\}/():;\*\"#<>\$&+!`|=\?@\s'']'

                $name = $name -replace $pattern, '-'

                $name

                $connector | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $path "$($name)_Exchange-Connector.json")

                $result = [PSCustomObject]@{
                    Name  = $connector.Name
                    Prop  = [PSCustomObject]@{
                        Enabled       = $connector.enabled
                        ConnectorType = $connector.ConnectorType
                        CreationDate  = $connector.WhenCreated
                    }
                    State = ''
                }

                $results.Add($result)
            }

            $finding.AffectedObjects = $results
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

return Inspect-ExchangeConnectors
