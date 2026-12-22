$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-Federation {
    Try {    
        $domains = Get-AcceptedDomain
        $results = [System.Collections.Generic.List[Object]]::new()

        $allConfigs = [System.Collections.Generic.List[Object]]::new()

        ForEach ($domain in $domains.DomainName) {
            $federatedConfig = $null
            $domainMark = $Error.Count
            Try {
                $federatedConfig = Get-FederationInformation -DomainName $domain -ErrorAction Stop
            }
            Catch {
                $lookupError = $_.Exception.Message
                While ($Error.Count -gt $domainMark) { $Error.RemoveAt(0) }
                $results.Add([PSCustomObject]@{
                        Name  = $domain
                        Prop  = [PSCustomObject]@{
                            TargetApplication = 'Not retrieved'
                            Domains           = $domain
                            TokenIssuer       = 'Not retrieved'
                            LookupStatus      = "Federation information could not be retrieved for this domain. $lookupError"
                        }
                        State = ''
                    })
                Continue
            }

            If ($null -eq $federatedConfig) {
                $results.Add([PSCustomObject]@{
                        Name  = $domain
                        Prop  = [PSCustomObject]@{
                            TargetApplication = 'None returned'
                            Domains           = $domain
                            TokenIssuer       = 'None returned'
                            LookupStatus      = 'The lookup succeeded but returned no federation information for this domain.'
                        }
                        State = ''
                    })
                Continue
            }
            $allConfigs.AddRange([object[]]@($federatedConfig))

            ForEach ($config in $federatedConfig) {
                $result = [PSCustomObject]@{
                    Name  = $domain
                    Prop  = [PSCustomObject]@{
                        TargetApplication = $config.TargetApplicationUri
                        Domains           = $config.DomainNames -join ','
                        TokenIssuer       = $config.TokenIssuerUris
                    }
                    State = ''
                }

                $results.Add($result)
            }
        }

        If ($allConfigs.Count -gt 0) {
            $exportMark = $Error.Count
            Try { $allConfigs | ConvertTo-Json -Depth 10 | Out-File (Join-Path $path 'FederatedConfiguration.json') -ErrorAction Stop }
            Catch {
                Write-Warning "Inspect-Federation: could not write FederatedConfiguration.json - $($_.Exception.Message). The finding is unaffected."
                While ($Error.Count -gt $exportMark) { $Error.RemoveAt(0) }
            }
        }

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

Inspect-Federation

<#
INVESTIGATIVE TIPS:
    - Review existing Federations. Identify unauthorized or unrecognized Federations then revoke them.
    - Threat actors can create unauthorized federations and use them to log into your tenant and perform actions. The user accounts used to do this will not appear in your directory, thereby allowing the threat actor to persist longer.
    - NOTE: This is a known SUNBURST TTP." 
#>
