$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$dnsHelpers = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Dns-Helpers.ps1')

. $dnsHelpers

Function Inspect-DKIMRecordsSelector1 {
    Try {
        $domains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/domains" -ErrorAction Stop).Value | Where-Object { $_.Id -notlike "*.*microsoft*.com" }

        # Third-party DKIM selectors commonly published by non-Microsoft mail platforms.
        # A domain that lacks the Microsoft-managed selector but publishes one of these is
        # DKIM signed by another platform, which downgrades the finding to informational.
        $DKIMSelectors = @(
            "google._domainkey", # Google Workspace (Gmail)
            "zoho._domainkey", # Zoho Mail
            "k1._domainkey", # Mailchimp, Barracuda, Mailgun
            "s1._domainkey", # SendGrid, Salesforce
            "s2._domainkey", # SendGrid, Salesforce
            "pm._domainkey", # ProtonMail, Postmark
            "protonmail._domainkey", # ProtonMail
            "fm1._domainkey", # Fastmail
            "fm2._domainkey", # Fastmail
            "fm3._domainkey", # Fastmail
            "smtp._domainkey", # Mailgun, Custom DKIM
            "p1._domainkey", # Proofpoint
            "p2._domainkey", # Proofpoint
            "scph0221._domainkey", # SparkPost
            "scph0311._domainkey", # SparkPost
            "scph0415._domainkey", # SparkPost
            "cm._domainkey", # Campaign Monitor
            "kl._domainkey", # Klaviyo
            "tmhes._domainkey", # Trend Micro HES
            "v1._domainkey", # Valimail
            "v2._domainkey", # Valimail
            "yandex._domainkey", # Yandex Mail
            "mail._domainkey", # GMX, Mail.com, Custom DKIM
            "zendesk1._domainkey", # Zendesk
            "atl._domainkey", # Atlassian (Jira, Confluence, Bitbucket, Trello)
            "sn1._domainkey", # ServiceNow
            "sn2._domainkey", # ServiceNow
            "default._domainkey", # Common custom DKIM selector
            "dkim._domainkey", # Common custom DKIM selector
            "email._domainkey"        # Common custom DKIM selector
        )

        $uncoveredDomains = [System.Collections.Generic.List[Object]]::new()
        $alternativelyCovered = [System.Collections.Generic.List[Object]]::new()

        ForEach ($domainName in $domains.Id) {
            $dkim_one_output = @()
            $errorMark = $Error.Count
            Try {
                $dkim_one_output = @(Resolve-DnsRecordValue -Name "selector1._domainkey.$domainName" -Type CNAME)
            }
            Catch {
                $dkim_one_output = @()
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            If ($dkim_one_output.Count -gt 0) { Continue }

            # The Microsoft-managed selector is not published; check for third-party
            # (alternate) DKIM selectors indicating signing by another mail platform.
            $alternatesFound = [System.Collections.Generic.List[Object]]::new()

            ForEach ($selector in $DKIMSelectors) {
                $errorMark = $Error.Count
                Try {
                    $dkim = @(Resolve-DnsRecordValue -Name "$selector.$domainName" -Type CNAME)

                    if ($dkim.Count -gt 0) {
                        $alternatesFound.Add("$selector -> $($dkim -join ', ')")
                    }
                }
                Catch {
                    # Do nothing if the DNS resolution fails
                    While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                }
            }

            If ($alternatesFound.Count -gt 0) {
                $alternativelyCovered.Add("$($domainName): Microsoft DKIM key 'selector1._domainkey' not found; alternate DKIM selector(s) present: $($alternatesFound -join '; ')")
            }
            Else {
                $uncoveredDomains.Add("$($domainName): Microsoft DKIM key 'selector1._domainkey' not found and no alternate DKIM selectors detected")
            }
        }

        $DKIMKeys = [System.Collections.Generic.List[Object]]::new()
        if ($uncoveredDomains.Count -gt 0) { $DKIMKeys.AddRange($uncoveredDomains) }
        if ($alternativelyCovered.Count -gt 0) { $DKIMKeys.AddRange($alternativelyCovered) }

        If ($DKIMKeys.Count -gt 0) {
            $finding.AffectedObjects = $DKIMKeys

            If ($uncoveredDomains.Count -gt 0) {
            }
            Else {
                # Every affected domain is covered by a third-party DKIM selector.
                Return $null
            }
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

return Inspect-DKIMRecordsSelector1
