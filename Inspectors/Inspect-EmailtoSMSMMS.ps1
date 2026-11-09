$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-EmailtoSMSMMS {
    Try {
        $domains = @("message.alltel.com", "alltelmessage.com", "sms.3rivers.net", "sms.bluecell.com", "myboostmobile.com", "sms.myboostmobile.com", "messaging.centurytel.net", "csouth1.com", "sms.mycricket.com", "mms.cricketwireless.net", "mms.mycricket.com", "mailmymobile.net", "sms.edgewireless.com", "msg.gci.net", "msg.fi.google.com", "text.houstoncellular.net", "inlandlink.com", "mymetropcs.com", "metropcs.sms.us", "tmomail.net", "pcs.ntelos.com", "sms.pscel.com", "text.republicwireless.com", "messaging.sprintpcs.com", "pm.sprint.com", "sprintpaging.com", "tms.suncom.com", "mobile.surewest.com", "email.uscc.net", "mms.uscc.net", "uscc.textmsg.com", "vtext.com", "vzwpix.com", "myvzw.com", "vmobl.com", "vmpix.com", "vxtras.com", "voicestream.net", "sms.wcc.net", "mmst5.tracfone.com", "txt.att.net", "mms.att.net")
        
        $rules = Get-TransportRule

        $tenantDomain = ((Get-MgOrganization).VerifiedDomains | Where-Object { $_.IsInitial }).Name
        
        $disabledRules = [System.Collections.ArrayList]::new()
        
        $missingDomainsRules = [System.Collections.ArrayList]::new()

        $results = [System.Collections.ArrayList]::new()
        
        $anyDomainBlocked = $false

        foreach ($rule in $rules) {
            if ($rule.FromScope -eq "InOrganization" -and ($rule.DeleteMessage -eq $true -or $null -ne $rule.RejectMessageReasonText -or $rule.Quarantine -eq $true)) {
                ForEach ($domain in $domains) {
                    $blockedDomains = $rule | Where-Object { $domain -in $_.RecipientAddressMatchesPatterns -or $domain -in $_.RecipientDomainIs }
                }
                
                if ($blockedDomains) {
                    $anyDomainBlocked = $true
                    $missingDomains = $domains | Where-Object { $_ -notin $blockedDomains }

                    if ($rule.State -eq "Disabled") {
                        $disabledRules.Add("Rule '$($rule.Identity)' (Disabled) would block domains: $($blockedDomains -join ', ').") | Out-Null
                    }

                    if ($missingDomains) {
                        $missingDomainsRules.Add("Rule '$($rule.Identity)' is missing domains: $($missingDomains -join ', ').") | Out-Null
                    }
                }
            }
        }

        $unblockedDomains = [System.Collections.ArrayList]::new()
        
        foreach ($domain in $domains) {
            $isBlocked = $false
            foreach ($rule in $rules) {
                if ($rule.FromScope -eq "InOrganization" -and $rule.RecipientAddressMatchesPatterns -contains $domain -and ($rule.DeleteMessage -eq $true -or $null -ne $rule.RejectMessageReasonText -or $rule.Quarantine -eq $true) -and $rule.State -eq "Enabled") {
                    $isBlocked = $true
                    break
                }
            }
            if (-not $isBlocked) {
                $unblockedDomains.Add($domain) | Out-Null
            }
        }

        if (-not $anyDomainBlocked) {
            $results.Add("No Transport Rules Blocking Outbound Messages to SMS/MMS Domains Found on $(($tenantDomain -split '.onmicrosoft.com')[0]) Tenant") | Out-Null
        }
        if ($disabledRules) {
            $results.Add($disabledRules) | Out-Null
        }
        if ($missingDomainsRules) {
            $results.AddRange($missingDomainsRules) | Out-Null
        }
        if ($unblockedDomains) {
            $results.Add("The following domains are not blocked by any enabled rule: $($unblockedDomains -join ', ').") | Out-Null
        }

        # Bug fix: the results list was built but never assigned to the finding, so the finding never
        # surfaced. Assign it before the return guard (consistent with the other inspectors).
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

return Inspect-EmailtoSMSMMS