$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

$intuneHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Intune-Helpers.ps1')

. $intuneHelper

Function Inspect-IntuneEPMConfiguration {
    Try {
        # SOTERIA-VERIFIED 2026-12-21: detection reads configuration policies, not elevation events.
        # privilegeManagementElevations is the elevation event report (learn.microsoft.com/en-us/graph/api/resources/intune-devices-privilegemanagementelevation),
        # processed every 24 hours (learn.microsoft.com/en-us/intune/epm/monitor-reports), so an empty
        # result does not mean EPM is unconfigured. A live app-only probe also returned HTTP 500 on it
        # three times of three, and no Learn page documents that behavior. The call is therefore
        # evidence only and never gates or throws.
        # The EPM entitlement is never used as a gate: the service plan reference lists Intune-EPM
        # only on Microsoft Intune Suite while Microsoft states E5 and E7 include EPM
        # (learn.microsoft.com/en-us/intune/fundamentals/planning-guide), so a negative catalogue test
        # would gate tenants that hold EPM. The catalogue is positive evidence only.
        # UNVERIFIED LIVE: the technologies and templateFamily values below come from the Learn enums
        # (endpointPrivilegeManagement, endpointSecurityEndpointPrivilegeManagement). They have not
        # been confirmed against a tenant that holds EPM policies, and settings versus rules policies
        # are not yet told apart.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1'
                        'Recommendation'  = 'Acquire Microsoft Intune Plan 1 (device management is the prerequisite for Endpoint Privilege Management), then re-run this inspector.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Endpoint Privilege Management'
            Return $finding
        }

        $read = Get-IntuneCatalogPolicies
        $epm = @($read.Page.Items | Where-Object {
                $ref = Get-IntuneField -InputObject $_ -Name 'templateReference'
                "$(Get-IntuneField -InputObject $_ -Name 'technologies' -Default '')" -match '(?i)endpointPrivilegeManagement' -or
                "$(Get-IntuneField -InputObject $ref -Name 'templateFamily' -Default '')" -match '(?i)endpointPrivilegeManagement'
            })
        If ($epm.Count -eq 0 -and $read.Page.Truncated) {
            Throw "configurationPolicies read truncated after $($read.Page.Pages) pages; absence of Endpoint Privilege Management policies cannot be concluded."
        }

        $unassigned = [System.Collections.Generic.List[string]]::new()
        ForEach ($p in $epm) {
            If (Test-IntuneAssignment -Kind 'configurationPolicies' -Id "$(Get-IntuneField -InputObject $p -Name 'id')") { Return $null }
            $unassigned.Add("$(Get-IntuneField -InputObject $p -Name 'name')") | Out-Null
        }

        $activity = 'Not read'
        $errorMark = $Error.Count
        Try {
            $ev = Invoke-MgGraphRequest -Method GET -Uri "https://$(Get-IntuneGraphRoot)/beta/deviceManagement/privilegeManagementElevations" -ErrorAction Stop
            $n = @(Get-IntuneField -InputObject $ev -Name 'value' -Default @()).Count
            $activity = If ("$(Get-IntuneField -InputObject $ev -Name '@odata.nextLink' -Default '')") { "$n or more" } Else { "$n" }
        }
        Catch {
            If ($epm.Count -eq 0 -and (Test-LicenseBlockedError -ErrorRecord $_)) {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                Add-LicenseGateEvidence -Finding $finding -Requirement 'Endpoint Privilege Management'
                Return $finding
            }
            $activity = "Not available (HTTP $(Get-IntuneHttpStatus -ErrorRecord $_))"
        }
        While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }

        $token = @(Get-TenantLicenseCatalogCached) | Where-Object { $_ -match '(?i)^(Intune-EPM|Microsoft_Intune_Suite)$' } | Select-Object -First 1
        $entitlement = If ($token) {
            "Confirmed: $token"
        }
        Else {
            'Not confirmed from the licence catalogue. Microsoft states Microsoft 365 E5 and E7 include Endpoint Privilege Management, and the service plan reference lists Intune-EPM only on Microsoft Intune Suite, so this is not proof the tenant lacks it.'
        }

        $finding.AffectedObjects.Add([PSCustomObject]@{
                Name  = 'Intune Endpoint Privilege Management'
                Prop  = [PSCustomObject]@{
                    'Status'                                   = If ($epm.Count -eq 0) { 'No Endpoint Privilege Management policies found' } Else { 'Endpoint Privilege Management policies exist but none are assigned' }
                    'EPM Policies Found'                       = [string]$epm.Count
                    'Unassigned Policies'                      = If ($unassigned.Count) { $unassigned -join '; ' } Else { 'None' }
                    'Match Basis'                              = 'configurationPolicies where technologies contains endpointPrivilegeManagement or templateReference.templateFamily contains EndpointPrivilegeManagement'
                    'Elevation Activity (reported, last 30 days)' = $activity
                    'EPM Entitlement'                          = $entitlement
                }
                State = ''
            }) | Out-Null

        If (@($finding.AffectedObjects).Count -gt 0) { Return $finding }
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

Return Inspect-IntuneEPMConfiguration
