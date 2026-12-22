$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-RiskWeeklyDigest {
    Try {
        # SOTERIA-VERIFIED 2026-10-19: Microsoft Entra ID Protection requires Entra ID P2.
        # "Using this feature requires Microsoft Entra ID P2 licenses", and the capability table
        # lists Risk policies, "Users at risk detected alerts", "Weekly digest", and "Microsoft
        # Graph | All risk reports" as No for Free and No for P1, Yes only for P2 / Entra Suite.
        #   https://learn.microsoft.com/en-us/entra/id-protection/overview-identity-protection
        # Routed through the shared resolver rather than comparing one service plan with -eq, so the
        # satisfying set stays in one place and the catalog is read once per run.
        $license = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $license) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Weekly Digest Not Enabled'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P2'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P2 to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P2'
            Return $finding
        }

        If ($license) {
            $policy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identityProtection/settings/notifications").isWeeklyDigestEnabled

            If (-NOT $policy) {
                $finding.AffectedObjects = "Weekly Digest is not enabled."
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

Return Inspect-RiskWeeklyDigest
