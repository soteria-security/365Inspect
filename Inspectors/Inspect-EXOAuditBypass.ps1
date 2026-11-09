$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)


Function Inspect-EXOAuditBypass {
    Try {
        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }

        $results = [System.Collections.Generic.List[Object]]::new()

        $auditBypass = Get-MailboxAuditBypassAssociation -ResultSize Unlimited | Where-Object { $_.AuditBypassEnabled -eq $true }

        if ($auditBypass.Count -gt 0) {
            $auditBypass | Export-CSV (Join-Path $path 'EXOMailboxAuditBypass.csv') -NoTypeInformation -Append

            ForEach ($bypass in $auditBypass) {
                $user = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=mailNickname eq '$($bypass.Identity)'").Value

                $result = [PSCustomObject]@{
                    Name = $bypass.Identity
                    Prop = [PSCustomObject]@{
                        DisplayName       = $user.displayName
                        UserPrincipalName = $user.userPrincipalName
                        Enabled           = $user.accountEnabled
                        EmailAddress      = $user.mail
                    }
                }

                $results.Add($result)
            }
        }

        If ($results) {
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

Inspect-EXOAuditBypass
