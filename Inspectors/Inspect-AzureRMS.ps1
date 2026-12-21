$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-AzureRMS {
    Try {
        $licensed = Test-LicenseRequirement -Requirement 'Azure Rights Management' -Catalog @(Get-TenantLicenseCatalogCached)

        $status = (Get-IRMConfiguration).AzureRMSLicensingEnabled

        If ($licensed) {
            If ($status -eq $false) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = 'Exchange Online IRM configuration'
                        Prop  = [PSCustomObject]@{
                            'AzureRMSLicensingEnabled' = 'False'
                            'LicenseRequirementMet'    = 'Azure Rights Management'
                            'Recommendation'           = 'Confirm the Azure Rights Management service is activated (Get-AipService returns Enabled), then run Set-IRMConfiguration -AzureRMSLicensingEnabled $true and validate with Test-IRMConfiguration.'
                        }
                        State = ''
                    }) | Out-Null
            }
        }
        ElseIf ($status -eq $false) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Azure Rights Management'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Azure Rights Management'
                        'Detail'          = "$(Get-LicenseGateDetail -Requirement 'Azure Rights Management')"
                        'Recommendation'  = 'Acquire a subscription that carries the Azure Rights Management service plan, such as Microsoft 365 Business Premium, Office 365 E3 or E5, Microsoft 365 E3 or E5, or Azure Information Protection Plan 1 as an add-on, then re-run this inspector.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Azure Rights Management'
            Return $finding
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

return Inspect-AzureRMS
