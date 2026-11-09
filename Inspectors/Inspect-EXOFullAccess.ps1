$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)


Function Inspect-EXOFullAccess {
    Try {
        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }

        $results = [System.Collections.Generic.List[Object]]::new()
        $fullAccess = Get-Mailbox -ResultSize Unlimited | Foreach-Object { Get-MailboxPermission $_ | Where-Object { ($_.User -ne 'NT AUTHORITY\SELF') -and ($_.AccessRights -eq 'FullAccess') } }

        if ($fullAccess.Count -gt 0) {
            $fullAccess | Export-CSV (Join-Path $path 'EXOFullAccessPermissions.csv') -NoTypeInformation -Append
            Foreach ($mailbox in $fullAccess) {
                $result = [PSCustomObject]@{
                    Name  = $mailbox.Identity
                    Prop  = [PSCustomObject]@{
                        'Permissions Holder Name' = $mailbox.User
                        AccessRights              = $mailbox.AccessRights -join ','
                        Deny                      = $mailbox.Deny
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

Inspect-EXOFullAccess
