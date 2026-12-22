$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

# Shared reader for the Intune Windows configuration surface. Supplies the paging and the generic
# settingInstance walker this inspector previously lacked.
$intuneHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Intune-Helpers.ps1')

. $intuneHelper

Function Inspect-IntuneConfigRefresh {
    <#
        Reports the state of Intune Device Config Refresh across Windows settings-catalog policies.

        CSP node, per policy:
            device_vendor_msft_dmclient_provider_{providerid}_configrefresh_enabled
        The choice value carries the answer as a _true or _false suffix. '{providerid}' is a literal
        placeholder token in the setting definition identifier, not a value to substitute, so the
        match is anchored on the identifier's suffix rather than on the whole string.
    #>
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1'
                        'Recommendation'  = "Acquire $('Microsoft Intune Plan 1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
            Return $finding
        }

        # The snapshot pages on @odata.nextLink and filters to Windows client-side. The previous
        # implementation sent '?$filter=' without the '$', which OData ignores, so it read every
        # platform while appearing to be scoped, and it read only the first page.
        $surface = Get-IntuneWindowsSurfaceSnapshot

        $enabled = [System.Collections.Generic.List[Object]]::new()
        $disabled = [System.Collections.Generic.List[Object]]::new()

        ForEach ($policy in @($surface.CatalogPolicies)) {
            # Every policy is examined. The previous implementation used Break in the else branch,
            # which abandoned the whole enumeration at the first policy that did not carry the
            # setting, so any policy after it was never looked at.
            $leaves = @($policy.Leaves | Where-Object { "$($_.SettingDefinitionId)" -like '*_configrefresh_enabled' })
            If ($leaves.Count -eq 0) { Continue }

            ForEach ($leaf in $leaves) {
                $state = Switch -Wildcard ("$($leaf.Value)") {
                    '*_configrefresh_enabled_false' { 'Disabled'; Break }
                    '*_configrefresh_enabled_true' { 'Enabled'; Break }
                    Default { "Unrecognised($($leaf.Value))" }
                }

                $row = [PSCustomObject]@{
                    Name  = "$($policy.Name)"
                    Prop  = [PSCustomObject]@{
                        'ConfigRefresh' = $state
                        'RawValue'      = "$($leaf.Value)"
                        'Assigned'      = $policy.IsAssigned
                        'Platforms'     = $policy.Platforms
                        'Technologies'  = $policy.Technologies
                    }
                    State = ''
                }

                # Accumulated per policy rather than reusing one loop variable. The previous
                # implementation never reset $message between iterations, so once any policy set it
                # the same message was re-added on every later pass.
                If ($state -eq 'Disabled') { $disabled.Add($row) | Out-Null }
                ElseIf ($state -eq 'Enabled') { $enabled.Add($row) | Out-Null }
            }
        }

        $coverage = [ordered]@{
            'WindowsPoliciesRead'   = @($surface.CatalogPolicies).Count
            'PoliciesEnabling'      = $enabled.Count
            'PoliciesDisabling'     = $disabled.Count
        }
        If ($surface.Truncated) {
            $coverage['CoverageWarning'] = "Partial read. $(@($surface.Notes) -join ' ')"
        }

        # A policy that explicitly turns Config Refresh off is the stronger statement, so it wins.
        If ($disabled.Count -gt 0) {
            ForEach ($row in $disabled) { $finding.AffectedObjects.Add($row) | Out-Null }
            ForEach ($row in $enabled) { $finding.AffectedObjects.Add($row) | Out-Null }
            $finding.AffectedObjects.Add([PSCustomObject]@{ Name = 'Assessment coverage'; Prop = [PSCustomObject]$coverage; State = '' }) | Out-Null
            Return $finding
        }

        If ($enabled.Count -eq 0) {
            $finding.AffectedObjects.Add([PSCustomObject]@{ Name = 'Assessment coverage'; Prop = [PSCustomObject]$coverage; State = '' }) | Out-Null
            Return $finding
        }

        # At least one policy enables Config Refresh and none disables it. The objective is met, so
        # no report row. The previous implementation had no clean path: a tenant that had configured
        # this correctly still received the ConfigRefreshNotEnabled finding.
        Return $null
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

Return Inspect-IntuneConfigRefresh
