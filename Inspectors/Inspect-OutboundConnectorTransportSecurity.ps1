$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Format-OutboundTransportValue {
    Param ($Value)

    $items = @($Value) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object {
        ("$_" -replace '^smtp:', '') -replace ';\d+$', ''
    }

    If (@($items).Count -eq 0) { Return 'None' }

    Return (@($items) -join ', ')
}

Function Inspect-OutboundConnectorTransportSecurity {
    Try {
        $connectors = [System.Collections.Generic.List[Object]]::new()

        $standard = @(Get-OutboundConnector)
        If ($standard.Count -gt 0) { $connectors.AddRange($standard) }

        $testMode = @(Get-OutboundConnector -IncludeTestModeConnectors $true)
        If ($testMode.Count -gt 0) { $connectors.AddRange($testMode) }

        If ($connectors.Count -eq 0) { Return $null }

        $flagged = [System.Collections.Generic.List[Object]]::new()
        $observed = [System.Collections.Generic.List[String]]::new()

        ForEach ($connector in $connectors) {
            $issues = [System.Collections.Generic.List[String]]::new()

            $tls = "$($connector.TlsSettings)".Trim()
            $dane = "$($connector.SmtpDaneMode)".Trim()
            $mtaSts = "$($connector.MtaStsMode)".Trim()

            If ($dane -eq 'None' -or $mtaSts -eq 'None') {
                $issues.Add('DowngradeProtectionDisabled')
            }

            If ($tls -eq '') {
                $issues.Add('TlsNotEnforced')
            }
            ElseIf ($tls -eq 'EncryptionOnly') {
                $issues.Add('TlsEncryptionOnly')
            }
            ElseIf ($tls -eq 'DomainValidation' -and "$($connector.TlsDomain)".Trim() -eq '') {
                $issues.Add('DomainValidationIncomplete')
            }

            If ($issues.Count -eq 0) { Continue }

            ForEach ($issue in $issues) {
                If (-not $observed.Contains($issue)) { $observed.Add($issue) }
            }

            $flagged.Add([PSCustomObject]@{
                    Name  = "$($connector.Name)"
                    Prop  = [PSCustomObject]@{
                        'Detected Conditions'    = (@($issues) -join ', ')
                        'Connector Type'         = "$($connector.ConnectorType)"
                        'Connector Source'       = "$($connector.ConnectorSource)"
                        'Enabled'                = "$($connector.Enabled)"
                        'Test Mode'              = "$($connector.TestMode)"
                        'Recipient Domains'      = (Format-OutboundTransportValue $connector.RecipientDomains)
                        'UseMXRecord'            = "$($connector.UseMXRecord)"
                        'Smart Hosts'            = (Format-OutboundTransportValue $connector.SmartHosts)
                        'TlsSettings'            = $(If ($tls -eq '') { 'Not configured' } Else { $tls })
                        'TlsDomain'              = $(If ("$($connector.TlsDomain)".Trim() -eq '') { 'None' } Else { "$($connector.TlsDomain)" })
                        'SmtpDaneMode'           = $dane
                        'MtaStsMode'             = $mtaSts
                        'IsTransportRuleScoped'  = "$($connector.IsTransportRuleScoped)"
                        'Created'                = "$($connector.WhenCreated)"
                        'Last Modified'          = "$($connector.WhenChanged)"
                    }
                    State = ''
                })
        }

        If ($flagged.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $flagged

        $precedence = @(
            'DowngradeProtectionDisabled',
            'TlsNotEnforced',
            'TlsEncryptionOnly',
            'DomainValidationIncomplete'
        )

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

return Inspect-OutboundConnectorTransportSecurity
