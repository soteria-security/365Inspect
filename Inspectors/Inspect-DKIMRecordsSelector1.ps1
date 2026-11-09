$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$dnsHelpers = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Dns-Helpers.ps1'

. $dnsHelpers

Function Inspect-DKIMRecordsSelector1 {
    Try {
        $domains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/domains" -ErrorAction Stop).Value | Where-Object { $_.Id -notlike "*.*microsoft*.com" }
        $domains_without_records = [System.Collections.Generic.List[Object]]::new()
        $appliedKey = [System.Collections.Generic.List[Object]]::new()
        $count = 0

        ForEach ($domainName in $domains.Id) {
            $dkim_one_output = $null

            Try {
                $dkim_one_output = @(Resolve-DnsRecordValue -Name "selector1._domainkey.$domainName" -Type CNAME)
            }
            Catch {
                $dkim_one_output = $null
            }

            If (-NOT $dkim_one_output) {
                $domains_without_records.Add("Microsoft Default DKIM Key 'selector1._domainkey.$domainName' Not Found")
            }
        }
        
        ForEach ($domain in $domains.Id) { 
            $DKIMSelectors = @(
                "selector1._domainkey", # Microsoft 365, Yahoo, AOL, Mimecast, HubSpot
                "selector2._domainkey", # Microsoft 365, Yahoo, AOL, Mimecast, HubSpot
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
            
            ForEach ($selector in $DKIMSelectors) {
                Try {
                    $dkim = @(Resolve-DnsRecordValue -Name "$selector.$domain" -Type CNAME)

                    if ($dkim) {
                        $appliedKey.Add("Alternative Selector Found: $selector → $($dkim -join ', ')")
                        $count++
                    }
                }
                Catch {
                    # Do nothing if the DNS resolution fails
                }
            }
        }
        
        $DKIMKeys = [System.Collections.Generic.List[Object]]::new()
        if ($domains_without_records.Count -gt 0) { $DKIMKeys.AddRange($domains_without_records) }
        if ($appliedKey.Count -gt 0) { $DKIMKeys.AddRange($appliedKey) }

        If (-NOT [string]::IsNullOrEmpty($DKIMKeys)) {
            $finding.AffectedObjects = $DKIMKeys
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

return Inspect-DKIMRecordsSelector1
