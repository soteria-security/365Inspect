$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

. (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

Function Inspect-PurviewDLPCopilotLocation {
    Try {
        $catalog = @(Get-TenantLicenseCatalogCached)

        If (-not (Test-LicenseRequirement -Requirement 'Microsoft 365 Copilot' -Catalog $catalog)) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Microsoft 365 Copilot or Copilot Chat is not licensed in this tenant'
                    Prop  = [PSCustomObject]@{
                        'Required' = 'Microsoft 365 Copilot'
                        'Effect'   = 'The Microsoft 365 Copilot data loss prevention location cannot be configured without a Copilot seat, so no assessment was performed.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft 365 Copilot'
            Return $finding
        }

        $labelGroundingLicensed = Test-LicenseRequirement -Requirement 'Azure Information Protection Plan 2' -Catalog $catalog

        $policies = @(Get-DlpCompliancePolicy -ErrorAction Stop)
        If ($policies.Count -eq 0) { Return $null }

        Function Test-CopilotScopedPolicy {
            Param($Policy)
            $names = @($Policy.PSObject.Properties.Name)

            If ($names -contains 'EnforcementPlanes' -and "$($Policy.EnforcementPlanes)" -match 'CopilotExperiences') { Return $true }

            If ($names -contains 'Locations' -and -not [string]::IsNullOrWhiteSpace("$($Policy.Locations)")) {
                Try {
                    $parsed = "$($Policy.Locations)" | ConvertFrom-Json
                    foreach ($entry in @($parsed)) {
                        If ("$($entry.Location)" -eq 'Copilot.M365') { Return $true }
                    }
                }
                Catch {
                    If ("$($Policy.Locations)" -match 'Copilot\.M365') { Return $true }
                }
            }

            Return $false
        }

        Function Get-CopilotLocationScope {
            Param($Policy)
            $errorMark = $Error.Count
            Try {
                $parsed = "$($Policy.Locations)" | ConvertFrom-Json
                foreach ($entry in @($parsed)) {
                    If ("$($entry.Location)" -ne 'Copilot.M365') { continue }
                    $inclusions = @($entry.Inclusions | ForEach-Object { "$($_.Type): $($_.DisplayName)" })
                    Return $(if ($inclusions.Count -gt 0) { $inclusions -join ', ' } else { 'No inclusions reported' })
                }
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
            Return 'Scope could not be parsed'
        }

        $copilotPolicies = @($policies | Where-Object { Test-CopilotScopedPolicy -Policy $_ })

        $rows = [System.Collections.Generic.List[Object]]::new()

        $licenceNote = if ($labelGroundingLicensed) {
            'The tenant holds an entitlement that includes the label-based restriction on Copilot grounding, so that capability is in scope for this tenant.'
        }
        else {
            'The label-based restriction on Copilot grounding requires E5, A5, a Purview suite, or an Information Protection and Governance add-on. The tenant does not hold one, so that capability resolves not applicable and is not assessed. The prompt and web-search safeguard assessed here is available to every Copilot and Copilot Chat seat.'
        }

        If ($copilotPolicies.Count -eq 0) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'No data loss prevention policy is scoped to the Microsoft 365 Copilot location'
                    Prop  = [PSCustomObject]@{
                        'Copilot-Scoped Policies' = '0'
                        'Total DLP Policies'      = "$($policies.Count)"
                        'Detection Basis'         = 'A policy is treated as Copilot-scoped when EnforcementPlanes contains CopilotExperiences, or when the Locations payload carries a location of Copilot.M365.'
                        'Licence Scope'           = $licenceNote
                    }
                    State = ''
                }) | Out-Null

            $finding.AffectedObjects = $rows
            Return $finding
        }

        $simulationModes = @('TestWithNotifications', 'TestWithoutNotifications')
        $simulationPolicies = @()
        $disabledPolicies = @()
        $enforcingPolicies = @()

        foreach ($policy in $copilotPolicies) {
            $names = @($policy.PSObject.Properties.Name)
            $mode = "$($policy.Mode)"
            $isSimulation = ($simulationModes -contains $mode) -or
                (($names -contains 'IsSimulationPolicy') -and ($policy.IsSimulationPolicy -eq $true))

            If ($isSimulation) { $simulationPolicies += $policy }
            elseif ($mode -eq 'Disable' -or $policy.Enabled -ne $true) { $disabledPolicies += $policy }
            else { $enforcingPolicies += $policy }

            $state = if ($isSimulation) { 'Simulation. The policy evaluates content and records matches but does not restrict Copilot.' }
            elseif ($mode -eq 'Disable' -or $policy.Enabled -ne $true) { 'Disabled. The policy does not evaluate or restrict anything.' }
            else { 'Enforcing.' }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($policy.Name)"
                    Prop  = [PSCustomObject]@{
                        'Mode'                 = $mode
                        'Enabled'              = "$($policy.Enabled)"
                        'Simulation Flag'      = if ($names -contains 'IsSimulationPolicy') { "$($policy.IsSimulationPolicy)" } else { 'Not reported' }
                        'State'                = $state
                        'Enforcement Planes'   = if ($names -contains 'EnforcementPlanes') { "$($policy.EnforcementPlanes)" } else { 'Not reported' }
                        'Copilot Location Scope' = Get-CopilotLocationScope -Policy $policy
                        'Distribution Status'  = if ($names -contains 'DistributionStatus') { "$($policy.DistributionStatus)" } else { 'Not reported' }
                        'Created By'           = if ($names -contains 'CreatedBy') { "$($policy.CreatedBy)" } else { 'Not reported' }
                        'Licence Scope'        = $licenceNote
                        'Propagation'          = 'A change to this policy can take up to four hours to reach the live Copilot experience, so an enforcing reading is not proof the control is already active.'
                    }
                    State = ''
                }) | Out-Null
        }

        If ($enforcingPolicies.Count -gt 0 -and $simulationPolicies.Count -eq 0 -and $disabledPolicies.Count -eq 0) { Return $null }

        $finding.AffectedObjects = $rows

        Return $finding
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'The Microsoft 365 Copilot data loss prevention location is not available to this tenant'
                    Prop  = [PSCustomObject]@{ 'Detail' = "$($_.Exception.Message)" }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft 365 Copilot'
            Return $finding
        }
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

Return Inspect-PurviewDLPCopilotLocation
