$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-ExecutableAttachments {
    Try {
        $rules = Get-TransportRule
        $actions = @(
            "Microsoft.Exchange.MessagingPolicies.Rules.Tasks.DeleteMessageAction", 
            "Microsoft.Exchange.MessagingPolicies.Rules.Tasks.RejectMessageAction",
            "Microsoft.Exchange.MessagingPolicies.Rules.Tasks.QuarantineAction"
        )

        $disabledRules = [System.Collections.Generic.List[Object]]::new()
        $hasEnabledRule = $False

        ForEach ($rule in $rules) {
            If ($rule.AttachmentHasExecutableContent -eq $true) {
                $ruleActionTypes = $rule.Actions | ForEach-Object { $_.GetType().FullName }

                $hasMatchingAction = ($ruleActionTypes | Where-Object { $_ -in $actions }).Count -gt 0

                If ($hasMatchingAction -or ($rule.DeleteMessage -eq $true) -or ($rule.Quarantine -eq $true)) {
                    if ($rule.State -eq "Disabled") {
                        $disabledRules.Add("Rule `"$($rule.Identity)`" is disabled.")
                    }
                    else {
                        $hasEnabledRule = $True
                    }
                }
            }
        }

        If (-NOT $hasEnabledRule) {
            $finding.AffectedObjects = @(($global:tenantDomain -split '.onmicrosoft.com')[0])

        }
        elseif (($hasEnabledRule -eq $true) -and (($disabledRules | Measure-Object).Count -gt 0)) {
            $finding.AffectedObjects = $disabledRules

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

return Inspect-ExecutableAttachments
