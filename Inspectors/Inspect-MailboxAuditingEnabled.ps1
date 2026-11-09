$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MailboxAuditingEnabled {
    Try {
        $audit_disabled = (Get-OrganizationConfig).AuditDisabled
        $results = [System.Collections.Generic.List[Object]]::new()

        If (! $audit_disabled) {
            $mailboxes_without_auditing = (Get-Mailbox -ResultSize Unlimited | Where-Object { (! $_.AuditEnabled) -and ($_.DisplayName -notlike "Discovery Search Mailbox") })

            ForEach ($mailbox in $mailboxes_without_auditing) {
                $result = [PSCustomObject]@{
                    Name  = $mailbox.DisplayName
                    Prop  = [PSCustomObject]@{
                        Alias        = $mailbox.Alias
                        UPN          = $mailbox.UserPrincipalName
                        AuditEnabled = $mailbox.AuditEnabled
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

return Inspect-MailboxAuditingEnabled
