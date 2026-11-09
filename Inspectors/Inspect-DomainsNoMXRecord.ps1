$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$dnsHelpers = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Dns-Helpers.ps1'

. $dnsHelpers

Function Inspect-DomainsNoMXRecord {
    Try {
        #Gather all accepted domains in the tenant
        $acceptedDomains = Get-AcceptedDomain | Where-Object { $_.Name -notlike "*.onmicrosoft.com" }

        #Define domains not in use
        $Domains = [System.Collections.Generic.List[Object]]::new()

        #Process mailboxes to determine what domains are not in use
        Foreach ($domain in $acceptedDomains) {
            #Ensure the domain has MX records, if not skip the domain
            $mx_records = $null

            Try {
                $mx_records = @(Resolve-DnsRecordValue -Name $domain.DomainName -Type MX)
            }
            Catch {
                $mx_records = $null
            }

            If (-NOT $mx_records) {
                $Domains.Add($domain)
            }
        }

        If ($Domains.count -gt 0) {
            $finding.AffectedObjects = $Domains.DomainName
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

Return Inspect-DomainsNoMXRecord
