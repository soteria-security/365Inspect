$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-OWASimplifiedClientAccess {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Azure Rights Management' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Outlook on the web Protect button'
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
        $irm = Get-IRMConfiguration
        If ($irm.SimplifiedClientAccessEnabled -eq $false) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Exchange Online IRM configuration'
                    Prop  = [PSCustomObject]@{
                        'SimplifiedClientAccessEnabled' = "$($irm.SimplifiedClientAccessEnabled)"
                        'AzureRMSLicensingEnabled'      = "$($irm.AzureRMSLicensingEnabled)"
                        'LicenseRequirementMet'         = 'Azure Rights Management'
                        'Recommendation'                = 'Confirm AzureRMSLicensingEnabled is True, then run Set-IRMConfiguration -SimplifiedClientAccessEnabled $true to show the Protect button in Outlook on the web.'
                    }
                    State = ''
                }) | Out-Null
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

return Inspect-OWASimplifiedClientAccess
