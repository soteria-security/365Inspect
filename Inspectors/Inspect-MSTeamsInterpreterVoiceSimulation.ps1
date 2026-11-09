$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MSTeamsInterpreterVoiceSimulation {
    Try {
        $policies = @(Get-CsTeamsMeetingPolicy -ErrorAction Stop)

        if ($policies.Count -eq 0) { Return $null }

        # Older MicrosoftTeams module versions do not expose the setting; skip rather
        # than misreport.
        if ($policies[0].PSObject.Properties.Name -notcontains 'VoiceSimulationInInterpreter') { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($policy in $policies) {
            if ($policy.VoiceSimulationInInterpreter -ne 'Enabled') { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($policy.Identity)"
                    Prop  = [PSCustomObject]@{
                        'AIInterpreter'                = "$($policy.AIInterpreter)"
                        'VoiceSimulationInInterpreter' = "$($policy.VoiceSimulationInInterpreter)"
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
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

Return Inspect-MSTeamsInterpreterVoiceSimulation
