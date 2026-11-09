$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$dnsHelpers = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Dns-Helpers.ps1'

. $dnsHelpers

Function Inspect-DMARCRecords {
    Try {
        $domains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/domains" -ErrorAction Stop).Value | Where-Object { $_.Id -notlike "*.*microsoft*.com" }
        $domains_without_records = [System.Collections.Generic.List[Object]]::new()

        ForEach ($domain in $domains.Id) {
            $dmarc_record = $null

            Try {
                $dmarc_record = @(Resolve-DnsRecordValue -Name "_dmarc.$domain" -Type TXT | Where-Object { $_ -match "DMARC1" })
            }
            Catch {
                $dmarc_record = $null
            }

            If (-NOT $dmarc_record) {
                $domains_without_records.Add($domain)
            }
        }

        If ($null -ne $domains_without_records) {
            $finding.AffectedObjects = $domains_without_records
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

return Inspect-DMARCRecords
