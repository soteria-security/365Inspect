$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-TeamsCallQueueRecording {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Teams Phone (call queues); Teams Premium (automatic recording)' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Teams Phone (call queues); Teams Premium (automatic recording)'
                        'Recommendation'  = "Acquire $('Teams Phone (call queues); Teams Premium (automatic recording)') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Teams Phone (call queues); Teams Premium (automatic recording)'
            Return $finding
        }
        $queues = $null
        Try {
            $queues = Get-CsCallQueue -ErrorAction Stop
        }
        Catch {
            # MicrosoftTeams module not connected, or no Teams Phone / call queues in this session.
            Return $null
        }

        if ($null -eq $queues -or @($queues).Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($q in $queues) {
            # AutoRecordingTemplateId = automatic recording (Voice Applications preview; may be absent on
            # tenants not in preview). ComplianceRecordingForCallQueueTemplateId = compliance recording (GA).
            $autoRec = if ($q.PSObject.Properties.Name -contains 'AutoRecordingTemplateId') { "$($q.AutoRecordingTemplateId)" } else { '' }
            $compRec = @()
            if ($q.PSObject.Properties.Name -contains 'ComplianceRecordingForCallQueueTemplateId') {
                $compRec = @($q.ComplianceRecordingForCallQueueTemplateId | Where-Object { $_ })
            }

            $hasAuto = -not [string]::IsNullOrWhiteSpace($autoRec)
            $hasComp = $compRec.Count -gt 0
            if (-not ($hasAuto -or $hasComp)) { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = "Call Queue: $($q.Name)"
                    Prop  = [PSCustomObject]@{
                        'CallQueueName'       = [string]$q.Name
                        'AutomaticRecording'  = if ($hasAuto) { "Enabled (template: $autoRec)" } else { 'Not configured' }
                        'ComplianceRecording' = if ($hasComp) { "Enabled ($($compRec.Count) template(s))" } else { 'Not configured' }
                        'Consideration'       = 'Calls answered by agents are recorded/transcribed and stored in SharePoint. Confirm caller and agent consent, recording retention, and who can access recordings meet the organization compliance requirements.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-TeamsCallQueueRecording
