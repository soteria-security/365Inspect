$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-TeamsBuiltInAgents {
    Try {
        # Built-in Teams agents (Roadmap 564766) are enabled by default for licensed users and are managed
        # via app-centric management in the Teams admin center, independently from org-wide Microsoft app
        # settings. There is no dedicated MicrosoftTeams cmdlet or Microsoft Graph endpoint that exposes
        # per-user/group availability of built-in Teams agents, so this control is surfaced for manual review
        # rather than detected programmatically. Cross-reference Inspect-TeamsTargetedMessagingApps, which
        # evaluates the Teams app permission/availability policy that governs the broader app/agent surface.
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
                Name  = "Built-in Teams agents availability requires manual review"
                Prop  = [PSCustomObject]@{
                    'Control'          = 'Built-in Teams agents (in chats, channels, and meetings) are enabled by default for licensed users and managed independently from org-wide Microsoft app settings (Roadmap 564766).'
                    'Why'              = 'Agents left enabled org-wide may expose AI assistance and data interactions beyond the intended audience; availability should be scoped to approved users and groups.'
                    'WhereToCheck'     = 'Teams admin center > Teams apps > Manage apps (app-centric management): review and scope built-in agent availability to approved users and groups.'
                    'RelatedInspector' = 'Inspect-TeamsTargetedMessagingApps (Teams app permission/availability policy)'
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

Return Inspect-TeamsBuiltInAgents
