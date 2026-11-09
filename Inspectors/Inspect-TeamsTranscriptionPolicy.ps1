$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-TeamsTranscriptionPolicy {
    Try {
        $builtinPolicies = @("Tag:AllOn", "Tag:RestrictedAnonymousAccess", "Tag:AllOff", "Tag:RestrictedAnonymousNoRecording", "Tag:Default", "Tag:Kiosk")

        $policies = $null
        Try {
            $policies = Get-CsTeamsMeetingPolicy | Where-Object { $_.Identity -notmatch ($builtinPolicies -join '|') }
        }
        Catch {
            Write-Warning -Message "Error retrieving Teams meeting policies. Manual verification required."
            Return $null
        }

        foreach ($policy in $policies) {
            $recordingDisabled = $policy.AllowCloudRecording -eq $false
            $transcriptionEnabled = $policy.AllowTranscription -eq $true

            if ($recordingDisabled -and $transcriptionEnabled) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = $policy.Identity
                    Prop  = [PSCustomObject]@{
                        'PolicyName'            = $policy.Identity
                        'AllowCloudRecording'   = [string]$policy.AllowCloudRecording
                        'AllowTranscription'    = [string]$policy.AllowTranscription
                        'Risk'                  = 'Recording disabled but transcription active — AI-generated meeting summaries may still be produced'
                        'Action'                = "Set-CsTeamsMeetingPolicy -Identity '$($policy.Identity)' -AllowTranscription `$false"
                    }
                    State = ''
                }) | Out-Null
            }
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

Return Inspect-TeamsTranscriptionPolicy
