$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CopilotAgentStoreSubmission {
    Try {
        # The "Built by your org" Agent Store submission-approval workflow (Roadmap 557173) is governed in the
        # Microsoft 365 admin center (Agents > All agents > Requests): makers submit agents built in Agent
        # Builder, and an admin reviews and approves them before publication. At the time this inspector was
        # authored, no Microsoft Graph endpoint or PowerShell cmdlet is documented that reads whether admin
        # review/approval is required for org-submitted agents, so this governance control is surfaced for
        # manual verification rather than detected programmatically.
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
                Name  = "Copilot Agent Store org-submission approval requires manual review"
                Prop  = [PSCustomObject]@{
                    'Control'      = 'Makers can submit custom Copilot agents (Agent Builder) to the Built by your org section of the Agent Store; an admin reviews and approves them in the Microsoft 365 admin center before publication (Roadmap 557173).'
                    'Why'          = 'If submitted agents are published without admin review, unvetted org agents may reach users and access organizational data.'
                    'WhereToCheck' = 'Microsoft 365 admin center > Copilot / Agents > All agents > Requests: confirm pending submissions require admin review/approval and that the review process is owned and active.'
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

Return Inspect-CopilotAgentStoreSubmission
