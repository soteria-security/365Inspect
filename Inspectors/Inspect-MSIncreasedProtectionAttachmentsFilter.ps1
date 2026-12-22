$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-MSIncreasedProtectionAttachmentsFilter {
    Try {
        $common_file_types = @('ade', 'adp', 'ani', 'bas', 'bat', 'chm', 'cmd', 'com', 'cpl', 'exe', 'hlp', 'ht', 'hta', 'inf', 'ins', 'isp', 'job', 'js', 'jse', 'lnk', 'mda', 'mdb', 'mde', 'mdz', 'msc', 'msi', 'msp', 'mst', 'pcd', 'pif', 'reg', 'scr', 'sct', 'shs', 'url', 'vb', 'vbe', 'vbs', 'wsc', 'wsf', 'wsh')
        $results = [System.Collections.Generic.List[Object]]::new()

        $transportBlocked = [System.Collections.Generic.List[string]]::new()
        ForEach ($rule in @(Get-TransportRule)) {
            $hasBlockingAction = ($rule.DeleteMessage -eq $true) -or
                                 ($rule.Quarantine -eq $true) -or
                                 (-NOT [string]::IsNullOrWhiteSpace($rule.RejectMessageReasonText)) -or
                                 (-NOT [string]::IsNullOrWhiteSpace($rule.RejectMessageEnhancedStatusCode))

            If ((-NOT $hasBlockingAction) -or ($rule.State -eq 'Disabled') -or ($rule.Mode -in @('Audit', 'AuditAndNotify'))) {
                Continue
            }

            ForEach ($word in @($rule.AttachmentExtensionMatchesWords | Where-Object { -NOT [string]::IsNullOrWhiteSpace($_) })) {
                $transportBlocked.Add($word.ToString().Trim().TrimStart('.').ToLower())
            }
        }

        $policies = @(Get-MalwareFilterPolicy)
        $enabledRulePolicies = @(Get-MalwareFilterRule | Where-Object { $_.State -eq 'Enabled' } | ForEach-Object { "$($_.MalwareFilterPolicy)" })
        $malware_filters = @($policies | Where-Object { ($_.Name -eq 'Default') -or ($enabledRulePolicies -contains $_.Name) -or ($enabledRulePolicies -contains "$($_.Identity)") })

        ForEach ($filter in $malware_filters) {
            $fileTypes = @(If ($filter.EnableFileFilter -eq $true) { $filter.FileTypes | ForEach-Object { "$_" } })
            $unfiltered_file_types = @($common_file_types | Where-Object { ($fileTypes -notcontains $_) -and ($transportBlocked -notcontains $_) })

            If ($unfiltered_file_types.Count -gt 0) {
                $results.Add([PSCustomObject]@{
                        Name  = "Filter Name: $($filter.Name)"
                        Prop  = [PSCustomObject]@{
                            FileFilterEnabled  = ($filter.EnableFileFilter -eq $true)
                            UnfilteredFileType = ($unfiltered_file_types -join ', ')
                        }
                        State = ''
                    })
            }
        }

        $finding.AffectedObjects = $results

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

return Inspect-MSIncreasedProtectionAttachmentsFilter
