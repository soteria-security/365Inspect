$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DomainSpoofingRule {
    Try {
        $rules = Get-TransportRule
        $flag = $False
        $domains = (Get-AcceptedDomain).DomainName

        $disabledRules = [System.Collections.Generic.List[Object]]::new()

        ForEach ($domain in $domains) {
            ForEach ($rule in $rules) {
                if (($rule.FromScope -eq "NotInOrganization") -AND ($rule.SenderDomainIs -contains $domain) -AND (($rule.DeleteMessage -eq $true) -OR ($null -ne $rule.RejectMessageReasonText) -OR ($rule.Quarantine -eq $true))) {
                    $flag = $True
                    if (($rule.FromScope -eq "NotInOrganization") -AND ($rule.SenderDomainIs -contains $domain) -AND (($rule.DeleteMessage -eq $true) -OR ($null -ne $rule.RejectMessageReasonText) -OR ($rule.Quarantine -eq $true)) -AND ($rule.State -eq "Disabled")) {
                        $disabledRules.Add("Rule `"$($rule.Identity)`" is disabled.")
                    }
                }
            }
        }

        If (($flag -eq $false) -and (($disabledRules | Measure-Object).Count -eq 0)) {
            $finding.AffectedObjects = @(($global:tenantDomain -split '.onmicrosoft.com')[0])
        }
        elseif (($flag -eq $true) -and (($disabledRules | Measure-Object).Count -gt 0)) {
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

return Inspect-DomainSpoofingRule
