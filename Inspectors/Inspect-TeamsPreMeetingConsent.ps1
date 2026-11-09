$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-TeamsPreMeetingConsent {
    Try {
        $policies = $null
        Try {
            $policies = Get-CsTeamsMeetingPolicy -ErrorAction Stop
        }
        Catch {
            # MicrosoftTeams module not connected in this session.
            Return $null
        }

        if ($null -eq $policies -or @($policies).Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($policy in $policies) {
            # ExplicitRecordingConsent: Enabled (explicit consent required), Disabled (implicit consent),
            # LegitimateInterest (less restrictive). Only present on builds that expose the property.
            if ($policy.PSObject.Properties.Name -notcontains 'ExplicitRecordingConsent') { continue }
            $consent = "$($policy.ExplicitRecordingConsent)"
            if ([string]::IsNullOrWhiteSpace($consent)) { continue }

            if ($consent -ne 'Enabled') {
                $meaning = switch ($consent) {
                    'Disabled'          { 'Implicit consent: participants are not required to explicitly agree before being recorded or transcribed.' }
                    'LegitimateInterest' { 'Legitimate interest: less restrictive consent; participants are not required to explicitly agree.' }
                    default             { 'Explicit consent is not enforced for this policy.' }
                }
                $rows.Add([PSCustomObject]@{
                        Name  = [string]$policy.Identity
                        Prop  = [PSCustomObject]@{
                            'PolicyName'               = [string]$policy.Identity
                            'ExplicitRecordingConsent' = $consent
                            'Meaning'                  = $meaning
                            'Action'                   = "Set-CsTeamsMeetingPolicy -Identity '$($policy.Identity)' -ExplicitRecordingConsent Enabled"
                        }
                        State = ''
                    })
            }
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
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

Return Inspect-TeamsPreMeetingConsent
