$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-DLPPolicyState {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Purview Data Loss Prevention' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Purview Data Loss Prevention'
                        'Recommendation'  = "Acquire $('Microsoft Purview Data Loss Prevention') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Purview Data Loss Prevention'
            Return $finding
        }
        $dlpCmdlet = Get-Command "Get-DlpCompliancePolicy" -ErrorAction SilentlyContinue

        If ($null -eq $dlpCmdlet) {
            Write-Warning "DLP Cmdlets are not available in this tenant or session."
            Return $null
        }
        Else {
            $dlpPolicies = Get-DlpCompliancePolicy | Where-Object { $_.Mode -notlike "Enable" }

            $policies = [System.Collections.Generic.List[Object]]::new()

            foreach ($policy in $dlpPolicies) {
                $result = [PSCustomObject]@{
                    Name  = $policy.Name
                    Prop  = [PSCustomObject]@{
                        State = $policy.mode
                    }
                    State = ''
                }

                $policies.Add($result)
            }

            If ($policies.Count -gt 0) {
                $finding.AffectedObjects = $policies
            }

            If (@($finding.AffectedObjects).Count -gt 0) {
                Return $finding
            }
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
return Inspect-DLPPolicyState
