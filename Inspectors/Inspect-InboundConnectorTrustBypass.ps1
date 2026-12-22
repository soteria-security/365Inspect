$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Format-InboundTrustValue {
    Param ($Value)

    $items = @($Value) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object {
        ("$_" -replace '^smtp:', '') -replace ';\d+$', ''
    }

    If (@($items).Count -eq 0) { Return 'None' }

    Return (@($items) -join ', ')
}

Function Inspect-InboundConnectorTrustBypass {
    Try {
        $connectors = @(Get-InboundConnector)

        If ($connectors.Count -eq 0) { Return $null }

        $flagged = [System.Collections.Generic.List[Object]]::new()
        $observed = [System.Collections.Generic.List[String]]::new()

        ForEach ($connector in $connectors) {
            $issues = [System.Collections.Generic.List[String]]::new()

            If ($connector.TreatMessagesAsInternal -eq $true) {
                $issues.Add('InternalTrustGranted')
            }

            $unrestricted = ($connector.RestrictDomainsToIPAddresses -ne $true) -and ($connector.RestrictDomainsToCertificate -ne $true)

            If ("$($connector.ConnectorType)" -eq 'Partner' -and $unrestricted) {
                If ($connector.RequireTls -ne $true) {
                    $issues.Add('UnauthenticatedPartnerTrust')
                }
                Else {
                    $issues.Add('PartnerTrustUnrestricted')
                }
            }

            If ((Format-InboundTrustValue $connector.AssociatedAcceptedDomains) -ne 'None') {
                $issues.Add('ScopedAcceptedDomains')
            }

            If ((Format-InboundTrustValue $connector.TrustedOrganizations) -ne 'None') {
                $issues.Add('CrossTenantTrust')
            }

            If ($issues.Count -eq 0) { Continue }

            ForEach ($issue in $issues) {
                If (-not $observed.Contains($issue)) { $observed.Add($issue) }
            }

            $flagged.Add([PSCustomObject]@{
                    Name  = "$($connector.Name)"
                    Prop  = [PSCustomObject]@{
                        'Detected Conditions'          = (@($issues) -join ', ')
                        'Connector Type'               = "$($connector.ConnectorType)"
                        'Connector Source'             = "$($connector.ConnectorSource)"
                        'Enabled'                      = "$($connector.Enabled)"
                        'Sender Domains'               = (Format-InboundTrustValue $connector.SenderDomains)
                        'Sender IP Addresses'          = (Format-InboundTrustValue $connector.SenderIPAddresses)
                        'RequireTls'                   = "$($connector.RequireTls)"
                        'RestrictDomainsToIPAddresses' = "$($connector.RestrictDomainsToIPAddresses)"
                        'RestrictDomainsToCertificate' = "$($connector.RestrictDomainsToCertificate)"
                        'TlsSenderCertificateName'     = $(If ("$($connector.TlsSenderCertificateName)".Trim() -eq '') { 'None' } Else { "$($connector.TlsSenderCertificateName)" })
                        'TreatMessagesAsInternal'      = "$($connector.TreatMessagesAsInternal)"
                        'Trusted Organizations'        = (Format-InboundTrustValue $connector.TrustedOrganizations)
                        'Associated Accepted Domains'  = (Format-InboundTrustValue $connector.AssociatedAcceptedDomains)
                        'Created'                      = "$($connector.WhenCreated)"
                        'Last Modified'                = "$($connector.WhenChanged)"
                    }
                    State = ''
                })
        }

        If ($flagged.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $flagged

        $precedence = @(
            'InternalTrustGranted',
            'UnauthenticatedPartnerTrust',
            'PartnerTrustUnrestricted',
            'ScopedAcceptedDomains',
            'CrossTenantTrust'
        )

        $key = @($precedence | Where-Object { $observed.Contains($_) })[0]

        $matched = @($flagged | Where-Object { (@($_.Prop.'Detected Conditions' -split ', ')) -contains $key })

        If ($key -in @('CrossTenantTrust')) { Return $null }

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

return Inspect-InboundConnectorTrustBypass
