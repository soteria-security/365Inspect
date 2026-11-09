$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-TeamsExternalMeetingBots {
    Try {
        # ExternalBotAccessMode (Get-/Set-CsTeamsMeetingPolicy, MicrosoftTeams module) controls external
        # meeting-assistant bot handling (MC1251206). Recommended/default = RequireApprovalWhenDetected.
        # Microsoft's docs disagree on the allow value (AllowAllBots in the cmdlet reference, AllowBots
        # in the conceptual doc), so match the allow condition defensively as ^Allow(All)?Bots$. Secure
        # values are RequireApprovalWhenDetected and BlockDetectedBots. A missing property (older module
        # or pre-rollout tenant) or an unrecognized value is surfaced for manual review, not assumed
        # secure or insecure.

        # Exclude the Microsoft-managed built-in template policies; evaluate Global and custom policies.
        $defaultPolicies = @("Tag:AllOn", "Tag:RestrictedAnonymousAccess", "Tag:AllOff", "Tag:RestrictedAnonymousNoRecording", "Tag:Default", "Tag:Kiosk")

        $teamsPolicies = Get-CsTeamsMeetingPolicy | Where-Object { $_.Identity -notmatch ($defaultPolicies -join '|') }

        $secureValues = @('RequireApprovalWhenDetected', 'BlockDetectedBots')

        $disabled = [System.Collections.Generic.List[Object]]::new()
        $unknown = [System.Collections.Generic.List[Object]]::new()
        $propertyPresent = $false

        Foreach ($policy in $teamsPolicies) {
            $mode = $policy.ExternalBotAccessMode

            If (-NOT [string]::IsNullOrEmpty([string]$mode)) {
                $propertyPresent = $true

                If ([string]$mode -match '^Allow(All)?Bots$') {
                    $disabled.Add("Policy Name: $($policy.Identity), ExternalBotAccessMode: $mode")
                }
                ElseIf ($secureValues -notcontains [string]$mode) {
                    $unknown.Add("Policy Name: $($policy.Identity), ExternalBotAccessMode: $mode")
                }
            }
        }

        If ($disabled.Count -gt 0) {
            $finding.AffectedObjects = $disabled
        }
        ElseIf (-NOT $propertyPresent) {
            $finding.AffectedObjects = @([PSCustomObject]@{
                    Name  = "External meeting bot handling could not be evaluated"
                    Prop  = [PSCustomObject]@{
                        'Detail' = 'The ExternalBotAccessMode setting was not present on the evaluated Teams meeting policies. The feature may not yet be rolled out to this tenant, or the MicrosoftTeams module in use predates the setting. Verify external bot handling manually.'
                    }
                    State = ''
                })
        }
        ElseIf ($unknown.Count -gt 0) {
            $finding.AffectedObjects = $unknown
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

Return Inspect-TeamsExternalMeetingBots
