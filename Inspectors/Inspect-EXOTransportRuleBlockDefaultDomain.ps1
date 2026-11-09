$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-EXOTransportRuleBlockDefaultDomain {
    Try {
        # Dynamically inject the tenant's default .onmicrosoft.com domain into the remediation guidance
        $defaultDomain = (Get-AcceptedDomain | Where-Object { ($_.DomainName -like "*.onmicrosoft.com") -and ($_.DomainName -notmatch '.mail.onmicrosoft.com') }).DomainName

        # The original inspector injected the live default domain into the remediation when present and
        # otherwise kept the generic phrasing. Build the noun phrase here and pass it as the {domain}
        # token so the outcome Remediation reads identically in both cases.
        If ($defaultDomain) {
            $domainToken = "the $defaultDomain"
        }
        Else {
            $domainToken = "your tenant's default .onmicrosoft.com"
        }

        $domain_rules = (Get-TransportRule | Where-Object { $_.SentToScope -eq 'InOrganization' -and (($_.RecipientAddressMatchesPatterns -match 'onmicrosoft.com') -or ($_.RecipientAddressContainsWords -match 'onmicrosoft')) })

        $rules = [System.Collections.Generic.List[Object]]::new()

        $medium = 0

        $high = 0

        If ($domain_rules.Count -eq 0) {
            $finding.AffectedObjects = 'No Transport Rules Found'
        }
        Else {
            ForEach ($rule in $domain_rules) {
                If (($rule.RejectMessageEnhancedStatusCode -like "*") -or ($rule.RejectMessageReasonText) -or ($rule.DeleteMessage -eq $true)) {
                    If ($rule.State -eq 'Enabled') {
                        If ($rule.Mode -ne 'Enforced') {
                            $rules.Add("$($rule.Name) is in $($rule.Mode) mode.")
                            $medium += 1
                        }
                    }
                    ElseIf ($rule.State -eq 'Disabled') {
                        $rules.Add("$($rule.Name) is disabled.")
                        $high += 1
                    }
                }
                ElseIf (($rule.Quarantine -eq $true)) {
                    If ($rule.State -eq 'Enabled') {
                        If ($rule.Mode -ne 'Enforced') {
                            $rules.Add("$($rule.Name) quarantines incoming messages and is in $($rule.Mode) mode.")
                            $medium += 1
                        }
                        Else {
                            $rules.Add("$($rule.Name) quarantines incoming messages.")
                            $medium += 1
                        }
                    }
                    ElseIf ($rule.State -eq 'Disabled') {
                        $rules.Add("$($rule.Name) is disabled.")
                        $high += 1
                    }
                }
                ElseIf (($rule.ModerateMessageByUser -like "*") -or ($rule.ModerateMessageByManager -like "*") -or ($rule.RedirectMessageTo -like "*")) {
                    If ($rule.State -eq 'Enabled') {
                        If ($rule.Mode -ne 'Enforced') {
                            $rules.Add("$($rule.Name) redirects the message for moderation and is in $($rule.Mode) mode.")
                            $medium += 1
                        }
                        Else {
                            $rules.Add("$($rule.Name) redirects the message for moderation.")
                            $medium += 1
                        }
                    }
                    ElseIf ($rule.State -eq 'Disabled') {
                        $rules.Add("$($rule.Name) is disabled.")
                        $high += 1
                    }
                }
            }

            $finding.AffectedObjects = $rules

            If ($medium -gt $high) {
            }
            ElseIf ($high -ge $medium) {
            }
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

return Inspect-EXOTransportRuleBlockDefaultDomain
