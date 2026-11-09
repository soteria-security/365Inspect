$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-InternalMailboxForwarding {
    Try {
        $mailboxes = Get-Mailbox -ResultSize Unlimited

        $knownDomains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization?$select=verifiedDomains").Value.verifiedDomains.name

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
            Try {
                $rules = Get-InboxRule -Mailbox $mailbox.UserPrincipalName | Where-Object { ($null -ne $_.ForwardTo) -or ($null -ne $_.ForwardAsAttachmentTo) -or ($null -ne $_.RedirectTo) }

                if ($rules.Count -gt 0) {
                    foreach ($domain in $knownDomains) {
                        $filtered = @($rules | Where-Object { ($_.ForwardTo -match "EX:/o=") -or ($_.ForwardAsAttachmentTo -match "EX:/o=") -or ($_.RedirectTo -match "EX:/o=") -or ($_.ForwardTo -like "*$domain") -or ($_.ForwardAsAttachmentTo -like "*$domain") -or ($_.RedirectTo -like "*$domain") })
                        if ($filtered.Count -gt 0) { $internalRulesEnabled.AddRange($filtered) }
                    }
                }
            }
            Catch {
                Continue
            }
        }

        if ($internalRulesEnabled.count -gt 0) {
            $internalRulesEnabled | Export-Csv (Join-Path $path 'ExchangeMailboxeswithInternalForwardingRules.csv') -NoTypeInformation -Append

            $internalForwarding = $internalRulesenabled | Sort-Object -Unique

            ForEach ($rule in $internalForwarding) {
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
                    Continue
                }
            }

            $finding.AffectedObjects = $results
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

Return Inspect-InternalMailboxForwarding
