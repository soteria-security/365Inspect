$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)


Function Inspect-EXOSendAsPermissions {
    Try {
        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }

        $results = [System.Collections.Generic.List[Object]]::new()
        $sendAs = Get-Mailbox -ResultSize Unlimited | Get-RecipientPermission | Where-Object { ($_.Trustee -ne 'NT AUTHORITY\SELF') -and ($_.AccessControlType -eq "Allow") }

        if (($sendAs | Measure-Object).Count -gt 0) {
            $sendAs | Export-CSV (Join-Path $path 'EXOSendAsPermissions.csv') -NoTypeInformation -Append

            Foreach ($mailbox in $sendAs) {
                $result = [PSCustomObject]@{
                    Name  = $mailbox.Identity
                    Prop  = [PSCustomObject]@{
                        'Permissions Holder Name' = $mailbox.Trustee
                        AccessRights              = $mailbox.AccessRights -join ','
                        AccessControlType         = $mailbox.AccessControlType
                        InheritanceType           = $mailbox.InheritanceType
                        IsInherited               = $mailbox.IsInherited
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

Inspect-EXOSendAsPermissions
