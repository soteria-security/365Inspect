$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-ExternalForwarding {
    Try {
        $mailboxes = Get-Mailbox -ResultSize Unlimited

        $knownDomains = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization?`$select=verifiedDomains").Value.verifiedDomains.name

        $results = [System.Collections.Generic.List[Object]]::new()

        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }

        foreach ($mailbox in $mailboxes) {
            $externalFWD = [System.Collections.Generic.List[Object]]::new()

            $rulesEnabled = Get-InboxRule -Mailbox $mailbox.UserPrincipalName | Where-Object { ($null -ne $_.ForwardTo) -or ($null -ne $_.ForwardAsAttachmentTo) -or ($null -ne $_.RedirectTo) } | Select-Object MailboxOwnerId, RuleIdentity, Name, ForwardTo, RedirectTo, ForwardAsAttachmentTo

            if (($rulesEnabled | Measure-Object).Count -gt 0) {
                $fwdTo = [System.Collections.Generic.List[Object]]::new()
                $redirectTo = [System.Collections.Generic.List[Object]]::new()
                $fwdAttachment = [System.Collections.Generic.List[Object]]::new()

                Foreach ($rule in $rulesEnabled) {
                    foreach ($x in $rule.ForwardTo) {
                        If ((![string]::IsNullOrWhiteSpace($x)) -and ($x -notmatch "\[EX:/o") -and ($knownDomains -notcontains ((($x -split '@')[1] -split '"')[0]))) {
                            $fwdTo.Add($rule)
                        }
                    }
                    foreach ($x in $rule.RedirectTo) {
                        If ((![string]::IsNullOrWhiteSpace($x)) -and ($x -notmatch "\[EX:/o") -and ($knownDomains -notcontains ((($x -split '@')[1] -split '"')[0]))) {
                            $redirectTo.Add($rule)
                        }
                    }
                    foreach ($x in $rule.ForwardAsAttachmentTo) {
                        If ((![string]::IsNullOrWhiteSpace($x)) -and ($x -notmatch "\[EX:/o") -and ($knownDomains -notcontains ((($x -split '@')[1] -split '"')[0]))) {
                            $fwdAttachment.Add($rule)
                        }
                    }
                }

                if ($fwdTo.Count -gt 0) { $externalFWD.AddRange($fwdTo) }
                if ($fwdAttachment.Count -gt 0) { $externalFWD.AddRange($fwdAttachment) }
                if ($redirectTo.Count -gt 0) { $externalFWD.AddRange($redirectTo) }

                #$externalFWD  | Export-Excel "$($path)\ExchangeMailboxeswithExternalForwardingRules.xlsx" -Append

                $mboxIds = $externalFWD

                Foreach ($id in $mboxIds) {
                    If ($id.MailboxOwnerID -match '[A-Za-z0-9]{8}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{12}') {
                        $result = [PSCustomObject]@{
                            Name  = $mailbox.DisplayName
                            Prop  = [PSCustomObject]@{
                                MailboxOwnerId        = $id.MailboxOwnerId
                                RuleIdentity          = $id.RuleIdentity
                                RuleName              = $id.Name
                                ForwardTo             = $id.ForwardTo
                                RedirectTo            = $id.RedirectTo
                                ForwardAsAttachmentTo = $id.ForwardAsAttachmentTo
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                    Else {
                        $result = [PSCustomObject]@{
                            Name  = $mailbox.Identity
                            Prop  = [PSCustomObject]@{
                                MailboxOwnerId        = $id.MailboxOwnerId
                                RuleIdentity          = $id.RuleIdentity
                                RuleName              = $id.Name
                                ForwardTo             = [string]$id.ForwardTo
                                RedirectTo            = [string]$id.RedirectTo
                                ForwardAsAttachmentTo = [string]$id.ForwardAsAttachmentTo
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                }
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

return Inspect-ExternalForwarding
