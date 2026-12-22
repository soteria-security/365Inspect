$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-TeamsMessagingSecurityPolicy {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding definitions
        # declare, resolved through the shared rule table rather than a token comparison kept here. One
        # vocabulary, one place to correct a rule, and the catalog is read once per run.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Defender for Office 365 Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        $rows = [System.Collections.Generic.List[Object]]::new()
        $reportingRows = [System.Collections.Generic.List[Object]]::new()
        $licenceNoteOnly = $false
        $chainState = 'Ok'
        $readSubmissionPolicy = $false
        $reportingEnabledPolicies = [System.Collections.Generic.List[String]]::new()

        # Safe Links for Teams is the only check here that needs Defender for Office 365, so it is the
        # only one the licence gate withholds. The Teams messaging policy check below reads native Teams
        # settings that no Defender entitlement controls, and runs either way.
        If ($licensed) {
            $errorMark = $Error.Count
            Try {
                $slPolicies = Get-SafeLinksPolicy -ErrorAction Stop
                foreach ($pol in $slPolicies) {
                    if ($pol.EnableSafeLinksForTeams -eq $false) {
                        $rows.Add([PSCustomObject]@{
                                Name  = "Safe Links Policy: $($pol.Name)"
                                Prop  = [PSCustomObject]@{
                                    'PolicyType'              = 'SafeLinksPolicy'
                                    'EnableSafeLinksForTeams' = 'False'
                                    'Recommendation'          = 'Run Set-SafeLinksPolicy -Identity ''<policy>'' -EnableSafeLinksForTeams $true to extend URL detonation to Teams chat.'
                                }
                                State = ''
                            })
                    }
                }
            }
            Catch {
                Write-Warning "Inspect-TeamsMessagingSecurityPolicy: Get-SafeLinksPolicy failed - $($_.Exception.Message)"
                Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }
        Else {
            $licenceNoteOnly = $true
            $rows.Add([PSCustomObject]@{
                    Name  = 'Licensing - Safe Links for Teams could not be evaluated'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Defender for Office 365 Plan 1'
                        'Detail'          = "$(Get-LicenseGateDetail -Requirement 'Microsoft Defender for Office 365 Plan 1')"
                        'Recommendation'  = 'Acquire Microsoft Defender for Office 365 Plan 1 (standalone or via Microsoft 365 E3, Microsoft 365 Business Premium, or Microsoft 365 E5) to extend URL detonation to Teams chat.'
                    }
                    State = ''
                })
        }

        # Teams messaging policies: third-party storage allowed, file sharing unrestricted. No Defender
        # entitlement governs these, so they are read regardless of the licence result above.
        $errorMark2 = $Error.Count
        Try {
            $tmPolicies = Get-CsTeamsMessagingPolicy -ErrorAction Stop

            # SOTERIA-VERIFIED 2026-11-02: end-user security reporting in Teams is a two-setting
            # chain, and reading only the Teams half passes a tenant whose reports reach nobody.
            #   Teams half   : Set-CsTeamsMessagingPolicy -AllowSecurityEndUserReporting, described
            #                  as determining whether users can report a security concern posted in
            #                  a message. Surfaced in the Teams admin center as the "Report a
            #                  security concern" toggle on the messaging policy.
            #   Defender half: Set-ReportSubmissionPolicy -ReportChatMessageEnabled (send to
            #                  Microsoft) and -ReportChatMessageToCustomizedAddressEnabled with
            #                  -ReportChatMessageAddresses (send to a reporting mailbox). Microsoft
            #                  documents this as on by default for new tenants, with existing
            #                  tenants needing to enable it.
            # With the Teams half on and both Defender destinations off, Microsoft states the
            # reported items do not show up correctly on the Submissions > User reported page.
            # https://learn.microsoft.com/en-us/defender-office-365/submissions-teams
            $usGovTenant = ("$(@($global:TenantType))" -in @('GCC', 'GCC High', 'DoD'))
            $reportingDisabledPolicies = [System.Collections.Generic.List[String]]::new()
            $reportingUnreadablePolicies = [System.Collections.Generic.List[String]]::new()

            foreach ($pol in $tmPolicies) {
                # Absent is not false. A parameter the tenant does not return has not been read, and
                # recording it as disabled would fabricate a finding rather than report one.
                If (@($pol.PSObject.Properties.Name) -notcontains 'AllowSecurityEndUserReporting') {
                    $reportingUnreadablePolicies.Add("$($pol.Identity)")
                }
                ElseIf ($pol.AllowSecurityEndUserReporting -eq $false) {
                    $reportingDisabledPolicies.Add("$($pol.Identity)")
                }
                ElseIf ($pol.AllowSecurityEndUserReporting -eq $true) {
                    $reportingEnabledPolicies.Add("$($pol.Identity)")
                }
                Else {
                    $reportingUnreadablePolicies.Add("$($pol.Identity)")
                }
            }

            If ($usGovTenant) {
                # Microsoft states user reporting of calls, meetings, and messages in Teams is not
                # supported in GCC, GCC High, or DoD, so the chain cannot be assessed and must never
                # be failed there.
                $chainState = 'NotApplicable'
                $reportingRows.Add([PSCustomObject]@{
                        Name  = 'Teams end-user security reporting - not available in this cloud'
                        Prop  = [PSCustomObject]@{
                            'Status'              = 'Not applicable'
                            'Cloud'               = "$(@($global:TenantType))"
                            'ServiceAvailability' = 'Microsoft states that user reporting of calls, meetings, and messages in Teams is not supported in U.S. Government organizations (Microsoft 365 GCC, GCC High, and DoD).'
                            'Consequence'         = 'The reporting chain was not evaluated, and its absence is an entitlement fact rather than a misconfiguration.'
                        }
                        State = ''
                    }) | Out-Null
            }
            ElseIf ($reportingEnabledPolicies.Count -gt 0) {
                # The Defender half is read after this Try block closes, not here. Its catch trims
                # the error records it handles, and an unreadable Exchange Online connection must
                # not be trimmed: it is the half of the chain that decides whether reports reach
                # anyone, so it has to reach the function-level catch and error the inspector
                # rather than scoring an unassessed chain as a passing control.
                $readSubmissionPolicy = $true
            }

            If ($chainState -eq 'Ok' -and $reportingDisabledPolicies.Count -gt 0) {
                $chainState = 'Disabled'
                $reportingRows.Add([PSCustomObject]@{
                        Name  = 'Teams end-user security reporting - disabled on one or more messaging policies'
                        Prop  = [PSCustomObject]@{
                            'Policies'            = ($reportingDisabledPolicies -join '; ')
                            'Setting'             = 'AllowSecurityEndUserReporting = False'
                            'Effect'              = 'Users assigned these policies cannot report a suspicious Teams message, chat, or guest invitation, so a reported-by-user signal never reaches the security team for that population.'
                            'Population Assessed' = 'No. The users assigned to each policy were not enumerated, so the size of the affected population is not stated. A user receives one effective policy by direct assignment, then by group assignment rank, then the Global policy.'
                            'Recommendation'      = 'Set the Report a security concern toggle to On in the Teams admin center messaging policy, unless the population is deliberately excluded.'
                        }
                        State = ''
                    }) | Out-Null
            }

            If ($reportingUnreadablePolicies.Count -gt 0) {
                $reportingRows.Add([PSCustomObject]@{
                        Name  = 'Teams end-user security reporting - setting not returned on one or more messaging policies'
                        Prop  = [PSCustomObject]@{
                            'Policies' = ($reportingUnreadablePolicies -join '; ')
                            'Status'   = 'Not evaluated'
                            'Effect'   = 'AllowSecurityEndUserReporting was not present on the returned policy object for these policies, so their reporting state was not evaluated. An absent property is not a disabled setting and is reported here rather than assumed either way.'
                        }
                        State = ''
                    }) | Out-Null
            }

            foreach ($pol in $tmPolicies) {
                $issues = [System.Collections.Generic.List[String]]::new()

                # AllowUserDeleteMessage / EditMessage are operational, not security - skip.
                # Focus on file-sharing and URL preview risk surface.
                $thirdPartyAllowed = $false
                foreach ($prop in 'AllowBox', 'AllowDropbox', 'AllowGoogleDrive', 'AllowShareFile', 'AllowEgnyte') {
                    if ($pol.$prop -eq $true) { $thirdPartyAllowed = $true; $issues.Add("$prop = True") }
                }

                if ($pol.AllowUrlPreviews -eq $true -and $pol.AllowFullChatPermissionsForGuests -eq $true) {
                    $issues.Add('AllowUrlPreviews + AllowFullChatPermissionsForGuests both true (guest URL preview attack surface)')
                }

                if ($issues.Count -eq 0) { continue }

                $rows.Add([PSCustomObject]@{
                        Name  = "Teams Messaging Policy: $($pol.Identity)"
                        Prop  = [PSCustomObject]@{
                            'PolicyType'        = 'CsTeamsMessagingPolicy'
                            'ThirdPartyStorage' = if ($thirdPartyAllowed) { 'Enabled' } else { 'Disabled' }
                            'Findings'          = ($issues -join '; ')
                            'Recommendation'    = 'Disable third-party storage providers in this Teams messaging policy unless required, and validate guest-URL-preview combination.'
                        }
                        State = ''
                    })
            }
        }
        Catch {
            Write-Warning "Inspect-TeamsMessagingSecurityPolicy: Get-CsTeamsMessagingPolicy failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
        }

        # The Defender half of the reporting chain, read outside the Try above so a failure is not
        # trimmed off $Error. Where the Exchange Online connection is unavailable the exception
        # reaches the function-level catch and the inspector is recorded as Errored, which keeps it
        # out of the score. Returning no finding instead would record Clean and score a chain that
        # was never assessed as a passing control.
        If ($readSubmissionPolicy) {
            $submissionPolicy = Get-ReportSubmissionPolicy -Identity DefaultReportSubmissionPolicy -ErrorAction Stop

            $toMicrosoft = ($submissionPolicy.ReportChatMessageEnabled -eq $true)
            $toMailbox = ($submissionPolicy.ReportChatMessageToCustomizedAddressEnabled -eq $true)
            $mailbox = @($submissionPolicy.ReportChatMessageAddresses | Where-Object { $_ })

            If (-not $toMicrosoft -and -not $toMailbox) {
                $chainState = 'Broken'
                $reportingRows.Add([PSCustomObject]@{
                        Name  = 'Teams end-user security reporting - users can report, but no destination is configured'
                        Prop  = [PSCustomObject]@{
                            'Teams Reporting Enabled'                     = ($reportingEnabledPolicies -join '; ')
                            'ReportChatMessageEnabled'                    = 'False'
                            'ReportChatMessageToCustomizedAddressEnabled' = 'False'
                            'ReportChatMessageAddresses'                  = if ($mailbox.Count) { ($mailbox -join '; ') } else { 'Not set' }
                            'Effect'                                      = 'Users can report a security concern from Teams, but neither destination is selected, so Microsoft states the reported items do not show up correctly on the Submissions > User reported page in the Defender portal.'
                            'Recommendation'                              = 'Turn on Monitor reported items in Microsoft Teams in the Defender portal under Settings > Email & collaboration > Teams user reported settings, and select a reported item destination.'
                        }
                        State = ''
                    }) | Out-Null
            }
        }

        $licenceNoteIsAll = ($licenceNoteOnly -and $rows.Count -eq 1)

        $key = $null
        If ($rows.Count -gt 0 -and -not $licenceNoteIsAll) { $key = 'CoverageGap' }
        ElseIf ($chainState -eq 'Broken') { $key = 'ReportingChainBroken' }
        ElseIf ($chainState -eq 'Disabled') { $key = 'ReportingDisabled' }
        ElseIf ($licenceNoteIsAll) { $key = 'Unlicensed' }

        If ($key) {
            $merged = [System.Collections.Generic.List[Object]]::new()
            Foreach ($row in $rows) { $merged.Add($row) | Out-Null }
            Foreach ($row in $reportingRows) { $merged.Add($row) | Out-Null }
            $finding.AffectedObjects = $merged
            If ($key -eq 'Unlicensed') { Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Defender for Office 365 Plan 1'; Return $finding }
            If ($key -in @('ReportingChainBroken', 'ReportingDisabled')) { Return $null }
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

Return Inspect-TeamsMessagingSecurityPolicy
