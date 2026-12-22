$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-MSTeamsEventsAttendanceReport {
    Try {
        $rows = [System.Collections.Generic.List[Object]]::new()

        # Permissiveness ordering, lowest first. The two policies do not share a value set, so
        # the values are mapped onto a common scale rather than compared as strings. Meeting
        # Disabled is equivalent to events ForceDisabled (organizers cannot view or download).
        # Events Disabled (off, organizers can turn it on) has no meeting-policy equivalent and
        # sits between the two. A string comparison would invert the finding.
        $eventsRank = @{
            'forcedisabled' = 0
            'disabled'      = 1
            'enabled'       = 2
            'forceenabled'  = 3
        }
        $meetingRank = @{
            'disabled'     = 0
            'enabled'      = 2
            'forceenabled' = 3
        }
        $rankLabel = @{
            0 = 'Off, organizers cannot turn it on'
            1 = 'Off, organizers can turn it on'
            2 = 'On, organizers can turn it off'
            3 = 'On, organizers cannot turn it off'
        }

        # Get-CsTeamsEventsPolicy returns every policy instance. Get-CsUserPolicyAssignment is
        # not used here: it requires an identity and Microsoft documents that it does not
        # currently support returning policies for multiple users.
        $eventsPolicies = @(Get-CsTeamsEventsPolicy -ErrorAction Stop)
        $meetingPolicies = @(Get-CsTeamsMeetingPolicy -ErrorAction Stop)

        If ($eventsPolicies.Count -eq 0) { Return $null }

        $meetingByIdentity = @{}
        Foreach ($mp in $meetingPolicies) { $meetingByIdentity["$($mp.Identity)"] = $mp }
        $globalMeeting = $meetingPolicies | Where-Object { "$($_.Identity)" -in @('Global', 'Tag:Global') } | Select-Object -First 1

        $anyForceEnabled = $false
        $anyDivergent = $false
        $anyUnmapped = $false

        Foreach ($ep in $eventsPolicies) {
            $epIdentity = "$($ep.Identity)"

            $hasEventsProp = $ep.PSObject.Properties.Name -contains 'AllowEngagementReport'
            $eventsValue = If ($hasEventsProp) { "$($ep.AllowEngagementReport)" } Else { '' }

            If (-not $hasEventsProp -or [string]::IsNullOrWhiteSpace($eventsValue)) {
                $rows.Add([PSCustomObject]@{
                        Name  = "Teams Events policy: $epIdentity"
                        Prop  = [PSCustomObject]@{
                            'EventsAllowEngagementReport' = 'Not returned by this tenant'
                            'Result'                      = 'Setting not yet delivered to this policy'
                            'Detail'                      = 'The events policy did not return a value for AllowEngagementReport. Microsoft general availability for this setting ran into late 2026 and the Teams events policy is documented as still in preview, so an absent value is not scored as a misconfiguration.'
                            'PolicyPreviewStatus'         = 'Microsoft documents the Teams events policy as still in preview.'
                        }
                        State = ''
                    })
                Continue
            }

            # Match the meeting policy of the same identity where one exists, otherwise compare
            # against the global meeting policy, which is what an unmatched events policy
            # inherits for meetings.
            $mp = $null
            $comparedAgainst = ''
            If ($meetingByIdentity.ContainsKey($epIdentity)) {
                $mp = $meetingByIdentity[$epIdentity]
                $comparedAgainst = $epIdentity
            }
            ElseIf ($null -ne $globalMeeting) {
                $mp = $globalMeeting
                $comparedAgainst = "$($globalMeeting.Identity) (no meeting policy named $epIdentity exists)"
            }

            $meetingValue = ''
            If ($null -ne $mp -and $mp.PSObject.Properties.Name -contains 'AllowEngagementReport') {
                $meetingValue = "$($mp.AllowEngagementReport)"
            }

            $eKey = $eventsValue.ToLowerInvariant()
            $mKey = $meetingValue.ToLowerInvariant()
            $eRank = If ($eventsRank.ContainsKey($eKey)) { $eventsRank[$eKey] } Else { $null }
            $mRank = If ($meetingRank.ContainsKey($mKey)) { $meetingRank[$mKey] } Else { $null }

            $isForceEnabled = ($eKey -eq 'forceenabled')
            $isDivergent = ($null -ne $eRank -and $null -ne $mRank -and $eRank -gt $mRank)
            $isUnmapped = ($null -eq $eRank)

            If (-not ($isForceEnabled -or $isDivergent -or $isUnmapped)) { Continue }

            If ($isForceEnabled) { $anyForceEnabled = $true }
            If ($isDivergent) { $anyDivergent = $true }
            If ($isUnmapped) { $anyUnmapped = $true }

            $result = If ($isUnmapped) { 'Events value not documented' }
            ElseIf ($isForceEnabled -and $isDivergent) { 'Divergent and organizers cannot disable reporting' }
            ElseIf ($isForceEnabled) { 'Organizers cannot disable reporting' }
            Else { 'Events reporting more permissive than meetings' }

            $prop = [PSCustomObject]@{
                'Result'                       = $result
                'EventsAllowEngagementReport'  = $eventsValue
                'EventsEffect'                 = If ($null -ne $eRank) { $rankLabel[$eRank] } Else { 'Not documented' }
                'MeetingAllowEngagementReport' = If ([string]::IsNullOrWhiteSpace($meetingValue)) { 'Not returned by this tenant' } Else { $meetingValue }
                'MeetingEffect'                = If ($null -ne $mRank) { $rankLabel[$mRank] } Else { 'Not documented or not returned' }
                'ComparedAgainstMeetingPolicy' = If ([string]::IsNullOrWhiteSpace($comparedAgainst)) { 'No meeting policy available for comparison' } Else { $comparedAgainst }
                'EventsInfoShownInReportMode'  = If ($ep.PSObject.Properties.Name -contains 'InfoShownInReportMode' -and -not [string]::IsNullOrWhiteSpace("$($ep.InfoShownInReportMode)")) { "$($ep.InfoShownInReportMode)" } Else { 'Not returned by this tenant' }
                'MeetingInfoShownInReportMode' = If ($null -ne $mp -and $mp.PSObject.Properties.Name -contains 'InfoShownInReportMode' -and -not [string]::IsNullOrWhiteSpace("$($mp.InfoShownInReportMode)")) { "$($mp.InfoShownInReportMode)" } Else { 'Not returned by this tenant' }
                'MeetingAllowTrackingInReport' = If ($null -ne $mp -and $mp.PSObject.Properties.Name -contains 'AllowTrackingInReport') { "$($mp.AllowTrackingInReport) (read-only; Microsoft marks this parameter reserved for internal use and its documented type conflicts with the conceptual guidance, so do not set it by script)" } Else { 'Not returned by this tenant' }
                'PolicyPreviewStatus'          = 'Microsoft documents the Teams events policy as still in preview.'
                'Licensing'                    = 'Effective April 1, 2026, some capabilities previously limited to Teams Premium are included with Teams Enterprise. Confirm the tenant entitlement before relying on any option in this area.'
            }

            If ($isForceEnabled) {
                $prop | Add-Member -NotePropertyName 'PrivacyNote' -NotePropertyValue 'Participant attendance and engagement data is collected for every event under this policy and organizers cannot turn it off. Treat this as a records and privacy governance decision requiring a named owner and a documented retention position, not as a hardening defect.'
            }

            $rows.Add([PSCustomObject]@{
                    Name  = "Teams Events policy: $epIdentity"
                    Prop  = $prop
                    State = ''
                })
        }

        # Events reporting is no more permissive than meetings everywhere, and no policy
        # forces it on.
        If ($rows.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $rows

        $key = If ($anyForceEnabled) { 'ReportingCannotBeDisabled' }
        ElseIf ($anyDivergent) { 'EventsMorePermissiveThanMeetings' }
        ElseIf ($anyUnmapped) { 'UndocumentedValue' }
        Else { 'SettingNotYetDelivered' }

        If ($key -in @('EventsMorePermissiveThanMeetings', 'SettingNotYetDelivered', 'UndocumentedValue')) { Return $null }
        Return $finding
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

return Inspect-MSTeamsEventsAttendanceReport
