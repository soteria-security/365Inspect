$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-TeamsAIMeetingArchive {
    Try {
        # A new tenant-wide policy lets Copilot (and Facilitator) retain key meeting insights beyond
        # the transcript retention period, with an admin-configurable archive duration, so Copilot can
        # keep answering questions about meetings after transcripts expire (roadmap 558933). At
        # authoring time there is no documented Get-CsTeamsMeetingPolicy / Get-CsTeamsAIPolicy property
        # or Graph setting that exposes this archive/retention configuration, so the control is
        # surfaced for manual review rather than detected programmatically. Cross-reference
        # Inspect-TeamsTranscriptionPolicy and Microsoft Purview retention for Copilot and AI apps.
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft 365 Copilot' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft 365 Copilot'
                        'Recommendation'  = "Acquire $('Microsoft 365 Copilot') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft 365 Copilot'
            Return $finding
        }
        $finding.AffectedObjects = @([PSCustomObject]@{
                Name  = "AI-generated meeting archive retention requires manual review"
                Prop  = [PSCustomObject]@{
                    'Control'          = 'Tenant-wide policy allowing Copilot/Facilitator to retain meeting insights beyond transcript retention, with an admin-configurable archive duration (roadmap 558933).'
                    'Why'              = 'Retaining AI-derived meeting content past the tenant transcript/retention window expands governed, discoverable data and can conflict with data-minimization, retention, and eDiscovery commitments if enabled without review.'
                    'WhereToCheck'     = 'Confirm whether the AI-generated meeting archive is enabled and review its configured retention duration against the organization policy in the Teams admin center, and review Microsoft Purview retention for Copilot and AI apps.'
                    'RelatedInspector' = 'Inspect-TeamsTranscriptionPolicy (Teams transcription policy)'
                }
                State = ''
            })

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

Return Inspect-TeamsAIMeetingArchive
