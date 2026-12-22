$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-DomainSpoofingRule {
    Try {
        $rules = Get-TransportRule

        $domains = @((Get-AcceptedDomain).DomainName |
            Where-Object { -NOT [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { $_.ToString().Trim().ToLower() })

        $flag = $False
        $domainEnforcing = $False

        $inactiveRules = [System.Collections.Generic.List[Object]]::new()
        $patternRules = [System.Collections.Generic.List[Object]]::new()

        ForEach ($rule in $rules) {
            If ($rule.FromScope -ne "NotInOrganization") {
                Continue
            }

            $hasBlockingAction = ($rule.DeleteMessage -eq $true) -or
                                 ($rule.Quarantine -eq $true) -or
                                 (-NOT [string]::IsNullOrWhiteSpace($rule.RejectMessageReasonText)) -or
                                 (-NOT [string]::IsNullOrWhiteSpace($rule.RejectMessageEnhancedStatusCode))

            If (-NOT $hasBlockingAction) {
                Continue
            }

            $matchesDomain = @($rule.SenderDomainIs |
                Where-Object { -NOT [string]::IsNullOrWhiteSpace($_) } |
                Where-Object { $_.ToString().Trim().ToLower() -in $domains }).Count -gt 0

            $senderPatterns = @(@($rule.FromAddressMatchesPatterns) + @($rule.FromAddressContainsWords) |
                Where-Object { -NOT [string]::IsNullOrWhiteSpace($_) } |
                ForEach-Object { $_.ToString().Trim().ToLower() } |
                Sort-Object -Unique)

            $matchedPatterns = @($senderPatterns | Where-Object {
                    $pattern = $_
                    @($domains | Where-Object { $_.Contains($pattern) -or $pattern.Contains($_) }).Count -gt 0
                })

            If (-NOT ($matchesDomain -or ($matchedPatterns.Count -gt 0))) {
                Continue
            }

            $flag = $True

            $descriptor = $(if ($matchesDomain) { "" } else { " matches sender addresses by pattern rather than by sender domain, and" })

            If ($rule.State -eq "Disabled") {
                $inactiveRules.Add("Rule `"$($rule.Identity)`"$descriptor is disabled.")
            }
            elseif ($rule.Mode -in @("Audit", "AuditAndNotify")) {
                $inactiveRules.Add("Rule `"$($rule.Identity)`"$descriptor is in $($rule.Mode) mode and takes no action that affects message delivery.")
            }
            elseif ($matchesDomain) {
                $domainEnforcing = $True
            }
            else {
                $patternRules.Add("Rule `"$($rule.Identity)`" matches sender addresses against the pattern(s) $($matchedPatterns -join ', ') instead of using the sender domain condition. Pattern matching is an unanchored regular expression evaluated against the whole address, so it also matches senders outside the owned domains.")
            }
        }

        If (($flag -eq $true) -and (($inactiveRules | Measure-Object).Count -gt 0)) {
            Return $null
        }
        elseif ((($patternRules | Measure-Object).Count -gt 0) -and (-NOT $domainEnforcing)) {
            $finding.AffectedObjects = $patternRules
        }
        elseif (($flag -eq $false) -and (($inactiveRules | Measure-Object).Count -eq 0)) {
            Return $null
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

return Inspect-DomainSpoofingRule
