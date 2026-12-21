$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$dnsHelpers = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Dns-Helpers.ps1')

. $dnsHelpers

Function Inspect-SPFRecords {
    Try {
        $domains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/domains").Value | Where-Object { $_.id -notlike "*.*microsoft*.com" }
        $domains_without_records = [System.Collections.Generic.List[Object]]::new()

        ForEach ($domain in $domains.Id) {
            $spf_record = @()
            $domainUnregistered = $false
            $errorMark = $Error.Count
            Try {
                $spf_record = @(Resolve-DnsRecordValue -Name $domain -Type TXT | Where-Object { $_ -match 'spf' })
            }
            Catch {
                If ("$($_.Exception.Message)" -like '*Non-existent domain*') { $domainUnregistered = $true }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            If (-NOT $domainUnregistered -and $spf_record.Count -eq 0) {
                $domains_without_records.Add($domain)
            }
        }

        If ($domains_without_records.Count -ne 0) {
            $finding.AffectedObjects = $domains_without_records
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

return Inspect-SPFRecords
