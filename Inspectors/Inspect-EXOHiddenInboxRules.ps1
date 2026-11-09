$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-EXOHiddenInboxRules {
    Try {
        $mailboxes = Get-EXOMailbox -ResultSize Unlimited -PropertySets Minimum

        $results = [System.Collections.Generic.List[Object]]::new()

        foreach ($mailbox in $mailboxes.UserPrincipalName) {
            Write-Host "Processing mailbox: $mailbox" -ForegroundColor Yellow

            $rules = Get-InboxRule -Mailbox $mailbox

            $hiddenrules = Get-InboxRule -Mailbox $mailbox -IncludeHidden | Where-Object { ($rules.RuleIdentity -notcontains $_.RuleIdentity) -and ($_.Name -ne 'Junk E-Mail Rule') -and ($_.Name -notmatch 'Microsoft.Exchange.OOF') -and ($_.Name -ne 'MSFT:TDX OOF Rules') }

            If ($hiddenRules) {
                $outpath = (Join-Path (Join-Path @($out_path) 'Exchange') 'HiddenInboxRules')

                Try {
                    New-Item -ItemType Directory -Force -Path $outpath | Out-Null
                    If ((Test-Path $outpath) -eq $true) {
                        $path = Resolve-Path $outpath
                        Write-Host "$($path.Path) created successfully."
                    }
                }
                Catch {
                    Write-Host "Directory not created. Please check permissions." -ForegroundColor Yellow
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

Return Inspect-EXOHiddenInboxRules 
