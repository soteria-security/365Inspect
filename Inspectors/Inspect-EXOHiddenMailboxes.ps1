$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)


Function Inspect-EXOHiddenMailboxes {
    Try {
        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }

        $results = [System.Collections.Generic.List[Object]]::new()
        $hiddenMailboxes = Get-Mailbox -ResultSize Unlimited | Where-Object { ($_.HiddenFromAddressListsEnabled -eq $true) -and ($_.Identity -notlike "DiscoverySearchMailbox*") }

        if ($hiddenMailboxes.Count -gt 0) {
            $hiddenMailboxes | Export-CSV (Join-Path $path 'EXOHiddenMailboxes.csv') -NoTypeInformation -Append

            ForEach ($mailbox in $hiddenMailboxes) {
                $result = [PSCustomObject]@{
                    Name  = $mailbox.Identity
                    Prop  = [PSCustomObject]@{
                        DisplayName     = $mailbox.DisplayName
                        SharedMailbox   = $mailbox.IsShared
                        ResourceMailbox = $mailbox.IsResource
                        IsDirSynced     = $mailbox.IsDirSynced
                    }
                    State = ''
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

Inspect-EXOHiddenMailboxes
