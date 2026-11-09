$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MFAEmailOnly {
    Try {
        $users = [System.Collections.Generic.List[Object]]::new()
        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/reports/authenticationMethods/userRegistrationDetails")
        $users.AddRange($query.value)
        While ($query.'@odata.nextLink') {
            $query = Invoke-GraphRequest -Method Get -Uri $query.'@odata.nextLink'
            $users.AddRange($query.value)
        } 
        
        $users = $users | Where-Object { (($_.methodsRegistered).Count -eq 1) -and ($_.methodsRegistered -eq 'email') } 

        $results = [System.Collections.Generic.List[Object]]::new()

        $admCount = 0

        Foreach ($user in $users) {
            $result = [PSCustomObject]@{
                Name  = $user.UserDisplayName
                Prop  = [PSCustomObject]@{
                    UserPrincipalName = $($user.UserPrincipalName)
                    IsAdmin           = $($user.IsAdmin)
                }
                State = ''
            }

            $results.Add($result)

            If ($user.IsAdmin) {
                $admCount += 1
            }
        }

        $finding.AffectedObjects = $results

        If ($admCount -ge 1) {
        }
        ElseIf ((($users | Measure-Object).Count -ge 1) -and ($admCount -eq 0)) {
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $_"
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
        Return $null
    }
}

return Inspect-MFAEmailOnly
