$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-DeviceRegistrationMFA {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = "Acquire $('Microsoft Entra ID P1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }
        $MFACAPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value | Where-Object { ($_.state -eq "Enabled") -and ($_.conditions.users.includeusers -eq 'All') -and ($_.conditions.applications.includeUserActions -eq 'urn:user:registerdevice') -and ($_.grantcontrols.builtincontrols -eq "Mfa") }

        If (! $MFACAPolicies) {
            $policy = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/policies/deviceRegistrationPolicy"
            # MFA Required to Register or Join Devices to Azure AD. Graph returns the string
            # enum 'notRequired'/'required' for multiFactorAuthConfiguration (same property
            # read by Inspect-DeviceRegistrationPolicy).
            If ($policy.multiFactorAuthConfiguration -eq 'notRequired') {
                $finding.AffectedObjects = "multiFactorAuthConfiguration: notRequired"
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

return Inspect-DeviceRegistrationMFA
