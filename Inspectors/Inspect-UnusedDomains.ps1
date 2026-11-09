$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$dnsHelpers = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Dns-Helpers.ps1'

. $dnsHelpers

Function Inspect-UnusedDomains {
    Try {
        $userMailboxes = Get-Mailbox -Resultsize Unlimited
        $distLists = Get-DistributionGroup -Resultsize Unlimited
        $publicFolders = Get-Mailbox -PublicFolder

        $acceptedDomains = Get-AcceptedDomain

        $unusedDomains = [System.Collections.Generic.List[Object]]::new()

        Foreach ($domain in $acceptedDomains) {
            $mx_records = $null

            Try {
                $mx_records = @(Resolve-DnsRecordValue -Name $domain.DomainName -Type MX)
            }
            Catch {
                $mx_records = $null
            }

            If ($mx_records) {
                $mailboxes = $userMailboxes | Where-Object { $_.EmailAddresses -match $domain.DomainName }
                $lists = $distLists | Where-Object { $_.EmailAddresses -match $domain.DomainName }
                $pubFolders = $publicFolders | Where-Object { $_.EmailAddresses -match $domain.DomainName }

                if (($mailboxes.count -eq 0) -and ($lists.count -eq 0) -and ($pubFolders.count -eq 0)) {
                    $unusedDomains.Add($domain)
                }
            }
        }

        If ($unusedDomains.count -gt 0) {
            $finding.AffectedObjects = $unusedDomains.DomainName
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

Return Inspect-UnusedDomains
