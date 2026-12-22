$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$dnsHelpers = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Dns-Helpers.ps1')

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
            $mx_record = @()
            $errorMark = $Error.Count
            Try {
                $mx_record = @(Resolve-DnsRecordValue -Name $domain.DomainName -Type MX)
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            If ($mx_record.Count -eq 0) {
                $Domains.Add($domain)
            }
        }

        If ($Domains.count -gt 0) {
            $finding.AffectedObjects = $Domains.DomainName
        }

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

Return Inspect-DomainsNoMXRecord
