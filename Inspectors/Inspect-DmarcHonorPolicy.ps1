$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-DmarcHonorPolicy {
    Try {
        # Skip preset policies - they are Microsoft-managed and configured via the preset wizard.
        $policies = Get-AntiPhishPolicy | Where-Object { $_.Enabled -eq $true -and $_.Name -notmatch "Preset" }

        If ($null -eq $policies -or $policies.Count -eq 0) {
            Return $null
        }

        # Microsoft-recommended action values when DMARC is honored.
        $recommendedQuarantineAction = 'Quarantine'
        $recommendedRejectAction = 'Reject'

        $results = [System.Collections.Generic.List[Object]]::new()

        ForEach ($policy in $policies) {
            $honor = $policy.HonorDmarcPolicy
            $quarantineAction = $policy.DmarcQuarantineAction
            $rejectAction = $policy.DmarcRejectAction

            # Display fallbacks for tenants where the property hasn't been
            # surfaced yet (older Exchange Online build).
            $honorDisplay = If ($null -eq $honor) { 'Not Set' } Else { [string]$honor }
            $quarantineDisplay = If ([string]::IsNullOrEmpty($quarantineAction)) { 'Not Set' } Else { [string]$quarantineAction }
            $rejectDisplay = If ([string]::IsNullOrEmpty($rejectAction)) { 'Not Set' } Else { [string]$rejectAction }

            $issues = [System.Collections.Generic.List[String]]::new()

            If ($honor -ne $true) {
                $issues.Add('HonorDmarcPolicy is not enabled')
            }
            If ($honor -eq $true -and $quarantineAction -and $quarantineAction -ne $recommendedQuarantineAction) {
                $issues.Add("DmarcQuarantineAction is '$quarantineAction' (recommended: $recommendedQuarantineAction)")
            }
            If ($honor -eq $true -and $rejectAction -and $rejectAction -ne $recommendedRejectAction) {
                $issues.Add("DmarcRejectAction is '$rejectAction' (recommended: $recommendedRejectAction)")
            }

            If ($issues.Count -eq 0) { Continue }

            $message = [PSCustomObject]@{
                Name  = $policy.Identity
                Prop  = [PSCustomObject]@{
                    'HonorDmarcPolicy'      = $honorDisplay
                    'DmarcQuarantineAction' = $quarantineDisplay
                    'DmarcRejectAction'     = $rejectDisplay
                    'Findings'              = ($issues -join '; ')
                }
                State = ''
            }

            $results.Add($message)
        }

        If ($results.Count -gt 0) {
            $hasHonorDisabled = $results | Where-Object { $_.Prop.Findings -match 'HonorDmarcPolicy is not enabled' }
            $finding.AffectedObjects = $results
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

Return Inspect-DmarcHonorPolicy
