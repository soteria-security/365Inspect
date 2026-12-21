$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$exchangeHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Exchange-Helpers.ps1')

. $exchangeHelper

$path = @($global:deliverables_path)

Function Inspect-InternalMailboxForwarding {
    Try {
        $mailboxes = @(Get-ExchangeMailboxInventory)

        $knownDomains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization?`$select=verifiedDomains").Value.verifiedDomains.name

        $results = [System.Collections.Generic.List[Object]]::new()

        $rulesEnabled = [System.Collections.Generic.List[Object]]::new()

        $internalRulesEnabled = [System.Collections.Generic.List[Object]]::new()

        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }

        foreach ($mailbox in $mailboxes) {
            $errorMark = $Error.Count
            Try {
                $rules = @((Get-ExchangeInboxRuleSet -Mailbox $mailbox.UserPrincipalName).Visible | Where-Object { Test-ForwardingInboxRule $_ })

                if ($rules.Count -gt 0) {
                    $filtered = @($rules | Where-Object { @(@($_.ForwardTo) + @($_.ForwardAsAttachmentTo) + @($_.RedirectTo) | Where-Object { $t = "$_"; $t -and ($t -match 'EX:/o=' -or @($knownDomains | Where-Object { $_ -and $t -match "@$([regex]::Escape($_))\]?$" }).Count -gt 0) }).Count -gt 0 })
                    if ($filtered.Count -gt 0) { $internalRulesEnabled.AddRange($filtered) }
                }
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                Continue
            }
        }

        if ($internalRulesEnabled.count -gt 0) {
            $internalRulesEnabled | Export-Csv (Join-Path $path 'ExchangeMailboxeswithInternalForwardingRules.csv') -NoTypeInformation -Append

            $internalForwarding = $internalRulesEnabled

            ForEach ($rule in $internalForwarding) {
                $errorMark2 = $Error.Count
                Try {
                    $name = $rule.MailboxOwnerId
                    $guidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

                    If ($name -match $guidPattern) {
                        $name = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$($name)").mailNickname
                    }

                    $result = [PSCustomObject]@{
                        Name  = $name
                        Prop  = [PSCustomObject]@{
                            RuleName     = $rule.Name
                            RuleIdentity = $rule.RuleIdentity
                        }
                        State = ''
                    }

                    If (-NOT [string]::IsNullOrEmpty($rule.ForwardTo)) {
                        $result.Prop | Add-Member -MemberType NoteProperty -Name ForwardTo -Value ($rule.ForwardTo -join ', ')
                    }
                    If (-NOT [string]::IsNullOrEmpty($rule.RedirectTo)) {
                        $result.Prop | Add-Member -MemberType NoteProperty -Name RedirectTo -Value ($rule.RedirectTo -join ', ')
                    }
                    If (-NOT [string]::IsNullOrEmpty($rule.ForwardAsAttachmentTo)) {
                        $result.Prop | Add-Member -MemberType NoteProperty -Name ForwardAsAttachmentTo -Value ($rule.ForwardAsAttachmentTo -join ', ')
                    }

                    $results.Add($result)
                }
                Catch {
                    Write-Output "Error processing rule $($rule.Name) for mailbox $($rule.MailboxOwnerId): $($_.Exception.Message)"
                    While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                    Continue
                }
            }

            $finding.AffectedObjects = $results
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

Return Inspect-InternalMailboxForwarding
