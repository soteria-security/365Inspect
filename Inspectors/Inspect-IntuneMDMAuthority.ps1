$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-IntuneMDMAuthority {
    Try {
        $mdmStamp = "$($global:tenantDomain)|$($global:SoteriaRunId)|intune-mdm-authority-v1"
        If ($null -eq $global:IntuneMdmAuthority -or "$($global:IntuneMdmAuthority.Stamp)" -ne $mdmStamp) {
            $authority = ''
            $errorMark = $Error.Count
            Try {
                $authority = "$((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/organization?`$select=id,mobileDeviceManagementAuthority" -ErrorAction Stop).value.mobileDeviceManagementAuthority)"
            }
            Catch {
                $authority = 'undetermined'
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
            If ([string]::IsNullOrWhiteSpace($authority)) { $authority = 'undetermined' }
            $global:IntuneMdmAuthority = [PSCustomObject]@{ Stamp = $mdmStamp; Value = $authority }
        }
        $mdmAuthority = "$($global:IntuneMdmAuthority.Value)"

        If ($mdmAuthority -eq 'intune') {
            Return $null
        }

        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table. A tenant with no Intune
        # entitlement has no device management to misdirect, so the authority value is not a
        # finding there. Resolved before the service-plan read, which is only needed to name the
        # plans in the report.
        $intuneLicensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $intuneLicensed) {
            Return $null
        }

        $servicePlans = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus" -ErrorAction Stop).Value).servicePlans

        $intunePlans = @($servicePlans | Where-Object { ($_.servicePlanName -match 'INTUNE') -and ($_.servicePlanName -ne 'INTUNE_O365') -and ($_.provisioningStatus -eq 'Success') } | ForEach-Object { $_.servicePlanName } | Sort-Object -Unique)

        $state = Switch ($mdmAuthority) {
            'unknown' { 'has never been set, so no device can enroll for management' }
            'office365' { 'is set to Office 365 Basic Mobility and Security, so Intune device management is not in effect' }
            'sccm' { 'is set to Configuration Manager, so Intune standalone device management is not in effect' }
            'undetermined' { 'could not be read from Microsoft Graph, so activation state is unconfirmed' }
            default { 'is not set to Intune' }
        }

        $finding.AffectedObjects.Add([PSCustomObject]@{
                Name  = 'Mobile Device Management Authority'
                Prop  = [PSCustomObject]@{
                    'MDMAuthority'          = "$($mdmAuthority)"
                    'ExpectedAuthority'     = 'intune'
                    'DeviceManagementState' = "The MDM authority $($state)."
                    'IntuneServicePlans'    = ($intunePlans -join ', ')
                }
                State = ''
            })

        $discriminator = Switch ($mdmAuthority) {
            'unknown' { 'AuthorityUnset' }
            'undetermined' { 'AuthorityUndetermined' }
            default { 'AuthorityNotIntune' }
        }

        If ($discriminator -in @('AuthorityUndetermined')) { Return $null }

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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Throw
    }
}

Return Inspect-IntuneMDMAuthority
