$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-MSTeamsAnonUsersMeetingStart {
    Try {
        $defaultPolicies = @("Tag:AllOn", "Tag:RestrictedAnonymousAccess", "Tag:AllOff", "Tag:RestrictedAnonymousNoRecording", "Tag:Default", "Tag:Kiosk")

        $errorMark = $Error.Count
        Try {
                $teamsPolicies = Get-CsTeamsMeetingPolicy | Where-Object { $_.Identity -notmatch ($defaultPolicies -join '|') }
                $policies = [System.Collections.Generic.List[Object]]::new()

                Foreach ($policy in $teamsPolicies) {
                    If ($policy.AllowAnonymousUsersToStartMeeting -eq $true) {
                        $policies.Add($policy.Identity)
                    }
                }

                If (($policies | Measure-Object).count -ne 0) {
                    $finding.AffectedObjects = $policies
                }
        }
        Catch {
            Write-Warning -Message "Error processing request. Manual verification required."
            $finding.AffectedObjects = "Error processing request."
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-MSTeamsAnonUsersMeetingStart
