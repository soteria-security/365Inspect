$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$dnsHelpers = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Dns-Helpers.ps1')

. $dnsHelpers

Function Inspect-SPFSoftFail {
    Try {
        $domains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/domains").Value | Where-Object { $_.id -notlike "*.*microsoft*.com" }
        $domains_with_soft_fail = [System.Collections.Generic.List[Object]]::new()

        ForEach ($domain in $domains.Id) {
            $spf_record = @()
            $errorMark = $Error.Count
            Try {
                $spf_record = @(Resolve-DnsRecordValue -Name $domain -Type TXT | Where-Object { $_ -match 'spf' })
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            If ($spf_record.Count -gt 0 -and (-NOT ($spf_record -Match "-all"))) {
                $domains_with_soft_fail.Add($domain)
            }
        }

        If ($domains_with_soft_fail.Count -ne 0) {
            $finding.AffectedObjects = $domains_with_soft_fail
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

return Inspect-SPFSoftFail
