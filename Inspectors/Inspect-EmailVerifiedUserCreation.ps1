$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)


Function Inspect-EmailVerifiedUserCreation {
    Try {

        $emailVerifiedUsers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/users?`$filter=creationtype eq 'EmailVerified'" -ErrorAction Stop).Value

        $results = [System.Collections.Generic.List[Object]]::new()

        If (($emailVerifiedUsers | Measure-Object).Count -gt 0) {
            $emailVerifiedUsers | Select-Object AccountEnabled, DisplayName, ShowInAddressList, UserPrincipalName, OtherMails | Export-Csv (Join-Path $path 'EmailVerifiedUserCreation.csv') -NoTypeInformation
        }

        foreach ($account in $emailVerifiedUsers) {
            $results.Add($account.UserPrincipalName)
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

Return Inspect-EmailVerifiedUserCreation
