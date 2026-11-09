$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-LargeAttachmentBlockingRule {
    Try {
        $rules = Get-TransportRule
        $flag = $False
        $ruleCount = 0

        $disabledRules = [System.Collections.Generic.List[Object]]::new()

        ForEach ($rule in $rules) {
            if (($null -ne $rule.AttachmentSizeOver) -AND (($rule.DeleteMessage -ne $false) -OR ($null -ne $rule.RejectMessageReasonText))) {
                $flag = $True
                $ruleCount += 1
                if (($flag -eq $true) -AND ($rule.State -eq "Disabled")) {
                    $disabledRules.Add("Rule `"$($rule.Identity)`" is disabled.")
                }
            }
        }

        If (-NOT $flag) {
            $finding.AffectedObjects = @(($global:tenantDomain -split '.onmicrosoft.com')[0])
        }
        elseif (($flag -eq $true) -and (($disabledRules | Measure-Object).Count -gt 0) -and ($ruleCount -le 1)) {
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

return Inspect-LargeAttachmentBlockingRule
