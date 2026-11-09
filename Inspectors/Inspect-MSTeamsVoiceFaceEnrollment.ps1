$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MSTeamsVoiceFaceEnrollment {
    Try {
        $rows = [System.Collections.Generic.List[Object]]::new()

        # Microsoft states voice and face enrollment is available only up to GCC and is not
        # available in GCC High or DoD. GCC moderate rides the global Graph endpoint, so a
        # non-global endpoint identifies the clouds that cannot hold the capability at all.
        # This is an entitlement fact, not a tenant misconfiguration, so it is gated exactly
        # like a licensing outcome rather than scored.
        $graphHost = "$(@($global:graphURI))"

        If ($graphHost -ne 'graph.microsoft.com') {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Cloud Not Supported - Voice and Face Enrollment Is Not Offered In This Cloud'
                    Prop  = [PSCustomObject]@{
                        'Graph Endpoint'      = $graphHost
                        'Required Endpoint'   = 'graph.microsoft.com (global service, which includes GCC moderate)'
                        'Reason'              = 'Microsoft documents voice and face enrollment as available only up to GCC. It is not available in GCC High or DoD, and Microsoft publishes no equivalent for 21Vianet, so the Teams AI policy enrollment settings cannot be held in this cloud.'
                        'Assessment Coverage' = 'Not assessed. This is a platform limitation, not a tenant finding.'
                    }
                    State = ''
                })
            $finding.AffectedObjects = $rows
            Return $finding
        }

        $policies = @(Get-CsTeamsAIPolicy -ErrorAction Stop)

        If ($policies.Count -eq 0) { Return $null }

        # Microsoft's Get-CsTeamsAIPolicy reference lists only EnrollFace, EnrollVoice, and
        # SpeakerAttributionBYOD among the values the cmdlet shows. PassiveVoiceEnrollment is
        # documented on Set-CsTeamsAIPolicy but not on the Get- reference, so an absent
        # property is reported as not applicable and must never be read as Disabled.
        $tracked = @(
            @{ Name = 'EnrollVoice'; Meaning = 'Manual voice enrollment through Teams Recognition settings.' },
            @{ Name = 'EnrollFace'; Meaning = 'Manual face enrollment for facial identification on supported cameras.' },
            @{ Name = 'PassiveVoiceEnrollment'; Meaning = 'Express voice enrollment. Builds a voice profile from in-meeting audio rather than a deliberate enrollment session.' },
            @{ Name = 'SpeakerAttributionBYOD'; Meaning = 'Speaker attribution in bring-your-own-device room scenarios.' }
        )

        $totalEnabled = 0

        Foreach ($policy in $policies) {
            $prop = [PSCustomObject]@{}
            $enabledCount = 0

            Foreach ($t in $tracked) {
                $name = $t.Name
                $present = $policy.PSObject.Properties.Name -contains $name
                $raw = If ($present) { "$($policy.$name)" } Else { '' }

                $reported = If (-not $present -or [string]::IsNullOrWhiteSpace($raw)) {
                    'Not returned - not applicable on this module version or tenant (do not read as Disabled)'
                }
                Else {
                    If ($raw -eq 'Enabled') { $enabledCount++ }
                    $raw
                }

                $prop | Add-Member -NotePropertyName $name -NotePropertyValue $reported
                $prop | Add-Member -NotePropertyName "$($name)_Purpose" -NotePropertyValue $t.Meaning
            }

            $totalEnabled += $enabledCount

            $prop | Add-Member -NotePropertyName 'DocumentedDefault' -NotePropertyValue 'All four settings default to Enabled on the Teams AI policy. The predecessor setting, EnrollUserOverride on the Teams meeting policy, defaulted to Disabled.'
            $prop | Add-Member -NotePropertyName 'SettingsAtEnabled' -NotePropertyValue "$enabledCount of 4 returned settings read as Enabled."
            $prop | Add-Member -NotePropertyName 'UserConsent' -NotePropertyValue 'Microsoft documents that a user must still opt in before a profile is created, and can unenroll and delete the profile at any time, including after an administrator disables the policy.'
            $prop | Add-Member -NotePropertyName 'Retention' -NotePropertyValue 'Profile removed immediately on unenrollment, within 90 days of Teams account deletion, and automatically after one year without use. A local Voice Isolation copy expires after 14 days.'
            $prop | Add-Member -NotePropertyName 'DataSubjectAccessGap' -NotePropertyValue 'Users enrolled through Express (passive) enrollment cannot export an audio recording, because none is retained; the export control is not shown. Manually enrolled users can export. Administrators cannot export enrollment data on a user behalf in either case.'
            $prop | Add-Member -NotePropertyName 'UserImpactOfDisabling' -NotePropertyValue 'Loses named speaker attribution in rooms, voice isolation, and face-based room experiences. Does not disable Copilot, meeting recap, or transcription.'
            $prop | Add-Member -NotePropertyName 'ControlSurface' -NotePropertyValue 'PowerShell only. The Teams AI policy has no equivalent toggle in the Teams admin center, although the admin center can view enrollment status and delete enrolled data.'

            $rows.Add([PSCustomObject]@{
                    Name  = "Teams AI policy: $($policy.Identity)"
                    Prop  = $prop
                    State = ''
                })
        }

        $finding.AffectedObjects = $rows

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }

        Return $null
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

return Inspect-MSTeamsVoiceFaceEnrollment
