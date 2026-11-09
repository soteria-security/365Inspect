$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-IntuneMDMAuthority {
    Try {
        # Back-ported from 365Inspect-Enterprise 2026-10-20. The authority is read once per run and
        # cached on a global because several Intune inspectors want it and it never changes mid-run.
        # Memoised once per run, not once per session. The stamp carries tenantDomain and the
        # per-run SoteriaRunId, as docs/inspector-contract.md requires of any $global: tenant state;
        # a bare $global: here would answer the next tenant's run with this tenant's authority.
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
        $intuneLicensed = Test-LicenseRequirement -Requirement "$($finding.LicenseRequirement)" -Catalog @(Get-TenantLicenseCatalog)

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
        Return $null
    }
}

Return Inspect-IntuneMDMAuthority
