$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-AutoForwarding {
    Try {
        $externalForwarding = Get-HostedOutboundSpamFilterPolicy

        If ($externalForwarding.AutoForwardingMode -eq "On") {
            $rules = Get-TransportRule
            $flag = $False

            $disabledRules = [System.Collections.Generic.List[Object]]::new()

            $enabledCount = 0

            ForEach ($rule in $rules) {
                If (($rule.MessageTypeMatches -eq "AutoForward") -AND ($rule.DeleteMessage -OR $rule.RejectMessageReasonText)) {
                    $flag = $True
                    if (($flag -eq $true) -AND ($rule.State -eq "Disabled")) {
                        $result = [PSCustomObject]@{
                            Name  = $rule.Name
                            Prop  = [PSCustomObject]@{
                                State              = $rule.State
                                MessageTypeMatches = $rule.MessageTypeMatches
                            }
                            State = ''
                        }
                        $disabledRules.Add($result)
                    }
                    ElseIf (($flag -eq $true) -AND ($rule.State -ne "Disabled")) {
                        $enabledCount += 1
                    }
                }
            }

            $discriminator = $null

            If (-NOT $flag) {
                $finding.AffectedObjects = @(($global:tenantDomain -split '.onmicrosoft.com')[0])
                $discriminator = 'NoBlockingRule'
            }
            elseif (($flag -eq $true) -and (($disabledRules | Measure-Object).Count -gt 0)) {
                $finding.AffectedObjects = $disabledRules
                $discriminator = 'DisabledRulesOnly'
            }

            If ($enabledCount -gt 0) {
                $discriminator = 'EnabledBlockingRules'
            }

            If (@($finding.AffectedObjects).Count -gt 0 -and $discriminator) {
                If ($discriminator -in @('EnabledBlockingRules')) { Return $null }
            }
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

return Inspect-AutoForwarding
