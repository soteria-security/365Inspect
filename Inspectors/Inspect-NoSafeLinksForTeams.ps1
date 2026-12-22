$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-NoSafeLinksForTeams {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Defender for Office 365 Plan 1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Defender for Office 365 Plan 1'
                        'Recommendation'  = "Acquire $('Microsoft Defender for Office 365 Plan 1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Defender for Office 365 Plan 1'
            Return $finding
        }
        $errorMark = $Error.Count
        Try {
            $policies = [System.Collections.Generic.List[Object]]::new()

            $safelinks_for_teams_policies = Get-SafeLinksPolicy

            foreach ($policy in $safelinks_for_teams_policies) {
                If ($policy.EnableSafeLinksForTeams -ne $true) {
                    $result = [PSCustomObject]@{
                        Name  = $policy.Identity
                        Prop  = [PSCustomObject]@{
                            EnableSafeLinksForTeams = $policy.EnableSafeLinksForTeams
                        }
                        State = ''
                    }

                    $policies.Add($result)
                }
            }

            $finding.AffectedObjects = $policies

        }
        Catch {
            Write-Warning "Inspect-NoSafeLinksForTeams: optional data source failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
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

return Inspect-NoSafeLinksForTeams
