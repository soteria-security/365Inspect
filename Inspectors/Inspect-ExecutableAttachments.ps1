$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-ExecutableAttachments {
    Try {
        $rules = Get-TransportRule

        $executableExtensions = @('app', 'bat', 'cmd', 'com', 'cpl', 'dll', 'dos', 'exe', 'hta', 'jar', 'js', 'jse', 'lnk', 'msc', 'msi', 'msp', 'os2', 'pif', 'ps1', 'reg', 'scf', 'scr', 'sct', 'vbe', 'vbs', 'vxd', 'w16', 'wsf', 'wsh')

        $inactiveRules = [System.Collections.Generic.List[Object]]::new()
        $extensionRules = [System.Collections.Generic.List[Object]]::new()
        $hasEnabledRule = $False

        ForEach ($rule in $rules) {
            $hasBlockingAction = ($rule.DeleteMessage -eq $true) -or
                                 ($rule.Quarantine -eq $true) -or
                                 (-NOT [string]::IsNullOrWhiteSpace($rule.RejectMessageReasonText)) -or
                                 (-NOT [string]::IsNullOrWhiteSpace($rule.RejectMessageEnhancedStatusCode))

            If (-NOT $hasBlockingAction) {
                Continue
            }

            If ($rule.AttachmentHasExecutableContent -eq $true) {
                If ($rule.State -eq "Disabled") {
                    $inactiveRules.Add("Rule `"$($rule.Identity)`" inspects attachments for executable content but is disabled.")
                }
                elseif ($rule.Mode -in @("Audit", "AuditAndNotify")) {
                    $inactiveRules.Add("Rule `"$($rule.Identity)`" inspects attachments for executable content but is in $($rule.Mode) mode and takes no action that affects message delivery.")
                }
                else {
                    $hasEnabledRule = $True
                }

                Continue
            }

            $matchedExtensions = @($rule.AttachmentExtensionMatchesWords |
                Where-Object { -NOT [string]::IsNullOrWhiteSpace($_) } |
                ForEach-Object { $_.ToString().Trim().TrimStart('.').ToLower() } |
                Where-Object { $_ -in $executableExtensions } |
                Sort-Object -Unique)

            If ($matchedExtensions.Count -eq 0) {
                Continue
            }

            If ($rule.State -eq "Disabled") {
                $inactiveRules.Add("Rule `"$($rule.Identity)`" blocks executable file extensions by name but is disabled.")
            }
            elseif ($rule.Mode -in @("Audit", "AuditAndNotify")) {
                $inactiveRules.Add("Rule `"$($rule.Identity)`" blocks executable file extensions by name but is in $($rule.Mode) mode and takes no action that affects message delivery.")
            }
            else {
                $extensionRules.Add("Rule `"$($rule.Identity)`" blocks $($matchedExtensions.Count) executable file extension(s) by name only ($($matchedExtensions -join ', ')). File extension matching does not inspect file properties, so a renamed executable is not detected.")
            }
        }

        If (-NOT $hasEnabledRule) {
            If (($extensionRules | Measure-Object).Count -gt 0) {
                ForEach ($inactiveRule in $inactiveRules) {
                    $extensionRules.Add($inactiveRule)
                }

                $finding.AffectedObjects = $extensionRules

            }
            elseif (($inactiveRules | Measure-Object).Count -gt 0) {
                $finding.AffectedObjects = $inactiveRules

            }
            else {

                Return $null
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

return Inspect-ExecutableAttachments
