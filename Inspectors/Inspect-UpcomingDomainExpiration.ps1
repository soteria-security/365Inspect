$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-UpcomingDomainExpiration {
    Try {
        $domains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/domains").Value | Where-Object { $_.Id -notlike "*.*microsoft*.com" }

        $results = [System.Collections.Generic.List[Object]]::new()

        #$apiKey = '54ab9a656b12690e89703874510a08feb6875989'
        $apiKey = 'Q8MCcyyVTvHk2COgsrvNkA'

        $output_type = 'json'

        foreach ($domain in $domains.id) {
            Try {
                #$expDate = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))https://api.viewdns.info/whois/?domain=$domain&apikey=$apiKey&output=$output_type" -ErrorAction Stop).response.rawdata | Select-String -Pattern "Registry Expiry Date: (.*)", "Domain expires: (.*)", "Registrar Registration Expiration Date: (.*)").Matches.Groups[1].Value 
                $expDate = (Invoke-RestMethod -Method Get -Uri "https://api.jsonwhoisapi.com/v1/whois?identifier=$domain" -Headers @{Authorization = $apiKey } -ErrorAction Stop).expires

                if ($expDate -match "T") {
                    $expDate = ($expDate).Split('T')[0]
                }

                If ($expDate) {
                    $upcomingExpiration = (New-Timespan -Start (Get-Date -Format yyyy/MM/dd) -End $expDate).Days

                    If ($upcomingExpiration -le 90) {
                        $results.Add("$domain expires in $upcomingExpiration days - Expiration Date: $($expDate.Trim())")
                    }
                }
                else {
                    $results.Add("$domain has no public whois information and does not expire.")
                }
            }
            Catch {
                $_.Exception.Message
            }
        }

        $finding.AffectedObjects = $results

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

Return Inspect-UpcomingDomainExpiration
