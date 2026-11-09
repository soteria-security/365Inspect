$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-GuestInviteDefaults {
    Try {
        $authPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/AuthorizationPolicy").Value

        $dangerousDefaults = [System.Collections.Generic.List[Object]]::new()

        if ($authPolicy.AllowInvitesFrom -like "everyone") {
            $dangerousDefaults.Add("All users, including Guests, can invite guests into the tenant")
        }
        ElseIf ($authPolicy.AllowInvitesFrom -eq 'adminsGuestInvitersAndAllMembers') {
            $dangerousDefaults.Add("All users, except Guests, can invite guests into the tenant")
        }

        If ($dangerousDefaults.count -ne 0) {
            $finding.AffectedObjects = $dangerousDefaults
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

return Inspect-GuestInviteDefaults
