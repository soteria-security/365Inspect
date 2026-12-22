$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-TeamsTranscriptGraphAccess {
    Try {
        $objects = [System.Collections.Generic.List[Object]]::new()

        # New tenant-level transcript Graph access control (MC1393806). The specific cmdlet/Graph
        # surface is not documented at authoring time, so it is surfaced for manual verification with
        # its configure-by deadline.
        $objects.Add([PSCustomObject]@{
                Name  = "Meeting transcript access via Microsoft Graph API requires review"
                Prop  = [PSCustomObject]@{
                    'Control'        = 'New Teams admin controls (MC1393806) govern whether applications and agents can read meeting transcripts (with or without speaker attribution) through the Microsoft Graph API.'
                    'ActionRequired' = 'Settings roll out late June 2026; enforcement begins approximately 30 days later (about July 29, 2026). Within 30 days, explicitly allow only approved applications, or apps relying on transcript access will receive access errors after enforcement.'
                    'WhereToCheck'   = 'Teams admin center > Settings & policies > Meetings (new experience), or Meetings > Meeting settings (classic). Also available via PowerShell.'
                }
                State = ''
            })

        # Related inspectable surface: application access policies grant apps access to online-meeting
        # artifacts, including transcripts (OnlineMeetingTranscript.Read.All), via Graph on behalf of
        # granted users. Enumerate them so each grant can be reviewed. Read defensively because the
        # Teams connection or cmdlet may be unavailable in some run modes.
        $errorMark = $Error.Count
        Try {
            $policies = Get-CsApplicationAccessPolicy -ErrorAction Stop
            Foreach ($policy in $policies) {
                $appIds = if ($policy.AppIds) { ($policy.AppIds -join ', ') } else { 'None' }
                $objects.Add([PSCustomObject]@{
                        Name  = "Application access policy: $($policy.Identity)"
                        Prop  = [PSCustomObject]@{
                            'AppIds'      = $appIds
                            'Description' = if ([string]::IsNullOrWhiteSpace($policy.Description)) { 'None' } else { $policy.Description }
                            'Note'        = 'Apps in this policy can access online-meeting artifacts, including transcripts, via Graph on behalf of granted users. Confirm each app should retain transcript access.'
                        }
                        State = ''
                    })
            }
        }
        Catch {
            Write-Warning "Get-CsApplicationAccessPolicy unavailable: $($_.Exception.Message)"
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $finding.AffectedObjects = $objects

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-TeamsTranscriptGraphAccess
