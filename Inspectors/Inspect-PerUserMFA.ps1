$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-PerUserMFA {
    Try {
        $users = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=accountEnabled eq true" -Headers @{ConsistencyLevel = 'eventual' }).Value | Where-Object { -Not [string]::IsNullOrEmpty($_.assignedLicenses) }

        $results = [System.Collections.Generic.List[Object]]::new()

        ForEach ($user in $users) {
            $mfaStatus = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users/$($user.id)/authentication/requirements")

            If ($mfaStatus.PerUserMfaState -ne 'disabled') {
                $result = [PSCustomObject]@{
                    Name  = $user.displayName
                    Prop  = [PSCustomObject]@{
                        UPN                 = $user.userPrincipalName
                        'Per-UserMFAStatus' = $mfaStatus.PerUserMfaState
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

Return Inspect-PerUserMFA
