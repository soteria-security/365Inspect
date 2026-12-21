$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-MSTeamsExternalBotAccess {
    Try {
        $rows = [System.Collections.Generic.List[Object]]::new()

        $policies = @(Get-CsTeamsMeetingPolicy -ErrorAction Stop)
        If ($policies.Count -eq 0) { Return $null }

        # Microsoft's cmdlet reference names the permissive value AllowAllBots; the conceptual
        # admin article names it AllowBots. Match both so the finding does not depend on which
        # spelling the service returns.
        $permissiveValues = @('AllowAllBots', 'AllowBots')
        $secureValue = 'RequireApprovalWhenDetected'
        $scopeNote = 'Lobby admission for meetings only. Does not cover application-permission access to transcripts or recordings, and does not apply to Teams Events.'

        $anyPermissive = $false
        $anyUndocumented = $false

        Foreach ($policy in $policies) {
            $hasProperty = $policy.PSObject.Properties.Name -contains 'ExternalBotAccessMode'
            $value = If ($hasProperty) { "$($policy.ExternalBotAccessMode)" } Else { '' }

            If (-not $hasProperty -or [string]::IsNullOrWhiteSpace($value)) {
                $rows.Add([PSCustomObject]@{
                        Name  = "$($policy.Identity)"
                        Prop  = [PSCustomObject]@{
                            'ExternalBotAccessMode' = 'Not returned by this tenant'
                            'Result'                = 'Control not yet delivered to this policy'
                            'Detail'                = 'The meeting policy did not return a value for ExternalBotAccessMode. The bot handling control has not reached this policy in this tenant, so the absent value is not scored as a misconfiguration. Recheck after the tenant rollout completes.'
                            'ControlScope'          = $scopeNote
                        }
                        State = ''
                    })
                Continue
            }

            # RequireApprovalWhenDetected is the documented default and passes silently.
            If ($value -eq $secureValue) { Continue }

            If ($permissiveValues -contains $value) {
                $anyPermissive = $true
                $rows.Add([PSCustomObject]@{
                        Name  = "$($policy.Identity)"
                        Prop  = [PSCustomObject]@{
                            'ExternalBotAccessMode' = $value
                            'Result'                = 'Fail - external bots admitted without approval'
                            'Detail'                = 'Bot detection is off for users assigned this policy. External meeting assistant bots are not marked and standard lobby policy applies to them, so Microsoft documents that they may be mistakenly admitted to meetings.'
                            'ExpectedValue'         = $secureValue
                            'ControlScope'          = $scopeNote
                            'UserImpactOfFix'       = 'Some external bots may still go undetected, and detection may occasionally misclassify a human participant as a bot. An organizer admits a misclassified participant from the lobby and marks them with the "This is not a bot" option.'
                            'AutoAdmittedUsers'     = "$($policy.AutoAdmittedUsers)"
                        }
                        State = ''
                    })
                Continue
            }

            # Unrecognised value: report for review rather than scoring it as a failure.
            $anyUndocumented = $true
            $rows.Add([PSCustomObject]@{
                    Name  = "$($policy.Identity)"
                    Prop  = [PSCustomObject]@{
                        'ExternalBotAccessMode' = $value
                        'Result'                = 'Value not documented'
                        'Detail'                = 'The policy returned a value this inspector does not recognise. Confirm the value against the current Set-CsTeamsMeetingPolicy reference before treating it as compliant or non-compliant.'
                        'ExpectedValue'         = $secureValue
                        'ControlScope'          = $scopeNote
                    }
                    State = ''
                })
        }

        # Every policy is at the documented secure default.
        If ($rows.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $rows

        $key = If ($anyPermissive) { 'BotsAdmittedWithoutApproval' }
        ElseIf ($anyUndocumented) { 'UndocumentedValue' }
        Else { 'ControlNotYetDelivered' }

        If ($key -in @('ControlNotYetDelivered', 'UndocumentedValue')) { Return $null }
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

return Inspect-MSTeamsExternalBotAccess
