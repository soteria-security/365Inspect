$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-LargeAttachmentBlockingRule {
    Try {
        $rules = Get-TransportRule
        $flag = $False
        $ruleCount = 0

        $inactiveRules = [System.Collections.Generic.List[Object]]::new()

        ForEach ($rule in $rules) {
            If ($null -eq $rule.AttachmentSizeOver) {
                Continue
            }

            $hasBlockingAction = ($rule.DeleteMessage -eq $true) -or
                                 ($rule.Quarantine -eq $true) -or
                                 (-NOT [string]::IsNullOrWhiteSpace($rule.RejectMessageReasonText)) -or
                                 (-NOT [string]::IsNullOrWhiteSpace($rule.RejectMessageEnhancedStatusCode))

            If (-NOT $hasBlockingAction) {
                Continue
            }

            $flag = $True
            $ruleCount += 1

            If ($rule.State -eq "Disabled") {
                $inactiveRules.Add("Rule `"$($rule.Identity)`" is disabled.")
            }
            elseif ($rule.Mode -in @("Audit", "AuditAndNotify")) {
                $inactiveRules.Add("Rule `"$($rule.Identity)`" is in $($rule.Mode) mode and takes no action that affects message delivery.")
            }
        }

        If (-NOT $flag) {
            $finding.AffectedObjects = @(($global:tenantDomain -split '.onmicrosoft.com')[0])
        }
        elseif (($inactiveRules | Measure-Object).Count -eq $ruleCount) {
            $finding.AffectedObjects = $inactiveRules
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

return Inspect-LargeAttachmentBlockingRule
