$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$exchangeHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Exchange-Helpers.ps1')

. $exchangeHelper

Function Inspect-EXOHiddenInboxRules {
    Try {
        $mailboxes = @(Get-ExchangeMailboxInventory | Where-Object { "$($_.RecipientTypeDetails)" -in 'UserMailbox', 'SharedMailbox' })

        $results = [System.Collections.Generic.List[Object]]::new()

        $mailboxIndex = 0

        foreach ($mailbox in $mailboxes.UserPrincipalName) {
            $mailboxIndex++
            Write-Host "Inspect-EXOHiddenInboxRules: [$mailboxIndex/$($mailboxes.Count)] $mailbox" -ForegroundColor Yellow

            $ruleSet = Get-ExchangeInboxRuleSet -Mailbox $mailbox

            $candidateRules = @($ruleSet.Relevant | Where-Object { -NOT (Test-SystemInboxRule $_) })

            If ($candidateRules.Count -eq 0) { Continue }

            $visibleIds = @($ruleSet.Visible | ForEach-Object { $_.RuleIdentity })

            $hiddenRules = @($candidateRules | Where-Object { $visibleIds -notcontains $_.RuleIdentity })

            If ($hiddenRules.Count -gt 0) {
                $outpath = (Join-Path (Join-Path $global:deliverables_path 'Exchange') 'HiddenInboxRules')

                $errorMark = $Error.Count
                Try {
                    New-Item -ItemType Directory -Force -Path $outpath | Out-Null
                    If ((Test-Path $outpath) -eq $true) {
                        $path = Resolve-Path $outpath
                        Write-Host "$($path.Path) created successfully."
                    }
                }
                Catch {
                    Write-Host "Directory not created. Please check permissions." -ForegroundColor Yellow
                    While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                }

                $hiddenRules | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $outpath "$(($mailbox -split '@')[0])_HiddenRules.json") 

                $result = [PSCustomObject]@{
                    Name  = $mailbox
                    Prop  = [PSCustomObject]@{
                    }
                    State = ''
                }

                $counter = 1

                ForEach ($hiddenRule in $hiddenRules) {
                    $result.Prop | Add-Member -MemberType NoteProperty -Name ("RuleName" + $counter) -Value $hiddenRule.Name
                    $result.Prop | Add-Member -MemberType NoteProperty -Name ("RuleIdentity" + $counter) -Value $hiddenRule.RuleIdentity
                    $result.Prop | Add-Member -MemberType NoteProperty -Name ("RuleEnabled" + $counter) -Value $hiddenRule.Enabled
                    $counter++
                }

                $results.Add($result)
            }
        }

        $finding.AffectedObjects = $results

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

Return Inspect-EXOHiddenInboxRules 
