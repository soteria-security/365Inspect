$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DomainExpiration {
    Try {
        $domains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/domains").Value | Where-Object { $_.Id -notlike "*.*microsoft*.com" }

        $results = [System.Collections.Generic.List[Object]]::new()

        $apiKey = '54ab9a656b12690e89703874510a08feb6875989'
        $output_type = 'json'

        foreach ($domain in $domains.Id) {
            Try {
                $expDate = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))https://api.viewdns.info/whois/?domain=$domain&apikey=$apiKey&output=$output_type" -ErrorAction Stop).response.rawdata | Select-String -Pattern "Registry Expiry Date: (.*)", "Domain expires: (.*)", "Registrar Registration Expiration Date: (.*)").Matches.Groups[1].Value 

                if ($expDate -match "T") {
                    $expDate = ($expDate).Split('T')[0]
                }

                $today = Get-Date -Format yyyy/MM/dd

                $timespan = (New-Timespan -Start $today -End $expDate).Days

                If ($expDate) { 
                    If ($timespan -le 0) {
                        $result = [PSCustomObject]@{
                            Name  = $domain
                            Prop  = [PSCustomObject]@{
                                Status         = "Registration Expired"
                                ExpirationDate = "Expiration Date: $($expDate.Trim())"
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                }
            }
            Catch {
                $exception = $_.Exception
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

Return Inspect-DomainExpiration
