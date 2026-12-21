$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

# Shared reader for the Intune Windows configuration surface (settings catalog plus custom OMA-URI).
$intuneHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Intune-Helpers.ps1')

. $intuneHelper

Function Inspect-WindowsRecallGovernance {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Microsoft Intune Plan 1 is not licensed in this tenant'
                    Prop  = [PSCustomObject]@{
                        'Required' = 'Microsoft Intune Plan 1'
                        'Effect'   = 'The WindowsAI Policy CSP nodes that govern Recall are read from Intune configuration policy, so Recall capture governance was not assessed.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
            Return $finding
        }

        $snapshot = Get-IntuneWindowsSurfaceSnapshot
        $recallRows = @(Get-IntuneRecallRows -Snapshot $snapshot)

        $allowState = Resolve-IntuneNodeState -Rows @($recallRows | Where-Object { $_.Node -eq 'AllowRecallEnablement' }) -NodeLabel 'AllowRecallEnablement' -ValueProperty 'Value'
        $snapshotState = Resolve-IntuneNodeState -Rows @($recallRows | Where-Object { $_.Node -eq 'DisableAIDataAnalysis' }) -NodeLabel 'DisableAIDataAnalysis' -ValueProperty 'Value'
        $dlpState = Resolve-IntuneNodeState -Rows @($recallRows | Where-Object { $_.Node -eq 'SetDataLossPreventionProvider' }) -NodeLabel 'SetDataLossPreventionProvider' -ValueProperty 'Value'

        $nodeStates = @($allowState, $snapshotState, $dlpState)

        $rows = [System.Collections.Generic.List[Object]]::new()

        $hardwareDisclosure = 'Copilot+ hardware applicability is UNCONFIRMED. Recall requires a Copilot+ PC meeting the Secured-core standard with a 40 TOPS NPU, 16 GB RAM, 8 logical processors, and 256 GB storage. No Microsoft Graph field reports any of that: hardwareInformation carries 40 properties and managedDevice carries 83, and a search of the entire Graph beta CSDL returns zero NPU, TOPS, or Copilot+ properties. These rows describe policy configuration, not the set of devices that can actually run Recall.'
        $defaultDisclosure = 'Reported values are the observed configuration only. The CSP default is deliberately not substituted for an unconfigured node, because Microsoft documents it two ways. The AllowRecallEnablement parameter table gives Default Value 1 and describes value 1 as "Recall is available", while prose on that same page states "By default, Recall is disabled for managed commercial devices". DisableAIDataAnalysis carries the same split: a table reading "0 (Default) | Enable Saving Snapshots for Recall" against prose reading "If the policy is not configured, snapshots will not be saved for use with Recall". An unconfigured node is reported as NotConfigured and is never resolved to an effective state.'

        $surfaceRow = [PSCustomObject]@{
            'Settings Catalog Policies Read' = "$(@($snapshot.CatalogPolicies).Count)"
            'Custom OMA-URI Profiles Read'   = "$(@($snapshot.CustomProfiles).Count)"
            'Recall Node Writes Found'       = "$($recallRows.Count)"
            'Surfaces'                       = 'Both surfaces are read: configurationPolicies plus per-policy /settings, and deviceConfigurations filtered to windows10CustomConfiguration with a single-object GET per profile, because omaSettings are not returned on the collection read. Reading only one surface would pass every tenant that used the other.'
            'Identifier Resolution'          = 'Settings-catalog nodes are matched at runtime by pattern on settingDefinitionId, accepting both the device_ and user_ prefixes, rather than by a literal identifier table. The naming convention is evidenced by a live capture of user_vendor_msft_policy_config_windowsai_turnoffwindowscopilot. The three Recall identifiers themselves are convention-derived and have not yet been observed in a live tenant.'
            'Hardware Scope'                 = $hardwareDisclosure
            'Default Value Handling'         = $defaultDisclosure
        }

        $coverage = If ($snapshot.Truncated) { "Partial. $(@($snapshot.Notes) -join ' ')" }
        Else { 'Complete. Both surfaces enumerated without hitting a read ceiling.' }
        $surfaceRow | Add-Member -NotePropertyName 'Coverage' -NotePropertyValue $coverage

        $rows.Add([PSCustomObject]@{
                Name  = 'Windows Recall governance collection summary'
                Prop  = $surfaceRow
                State = ''
            }) | Out-Null

        foreach ($state in $nodeStates) {
            $meaning = Switch ($state.Node) {
                'AllowRecallEnablement' { '0 = Recall is not available. 1 = Recall is available. Device scope. Applies to Pro, Enterprise, Education, and IoT Enterprise. Requires Windows 11 version 24H2 with KB5055627 [10.0.26100.3915] or later.' }
                'DisableAIDataAnalysis' { '0 = users may choose to save snapshots. 1 = snapshots are not saved, and any previously saved snapshots are deleted. Device and user scope. Applies to Pro, Enterprise, Education, and IoT Enterprise. Requires Windows 11 version 24H2 with KB5055627 [10.0.26100.3915] or later.' }
                Default { 'String naming the registry location and binary of a Recall data loss prevention provider. Device scope. Enterprise and Education client SKUs only, so this control is unavailable on Windows Pro. Requires Windows 11 version 24H2 with KB5065789 [10.0.26100.6725] or later. Microsoft Purview is currently the only supported provider.' }
            }

            $observed = If ($state.IsConflicted) { "Conflicted across $(@($state.DistinctValues).Count) assigned policies: $(@($state.DistinctValues) -join ', ')" }
            ElseIf (("$($state.EffectiveValue)" -eq 'NotConfigured') -and (@($state.UnassignedRows).Count -gt 0)) { 'NotConfigured on any assigned policy. Written by an unassigned policy only.' }
            ElseIf ("$($state.EffectiveValue)" -eq 'NotConfigured') { 'NotConfigured on either surface.' }
            Else { "$($state.EffectiveValue)" }

            $rows.Add([PSCustomObject]@{
                    Name  = "WindowsAI CSP node: $($state.Node)"
                    Prop  = [PSCustomObject]@{
                        'Observed Value'      = $observed
                        'Assigned Policies'   = "$(@($state.AssignedRows).Count)"
                        'Unassigned Policies' = "$(@($state.UnassignedRows).Count)"
                        'Value Meaning'       = $meaning
                        'Default Not Assumed' = $defaultDisclosure
                        'Hardware Scope'      = $hardwareDisclosure
                    }
                    State = ''
                }) | Out-Null
        }

        foreach ($row in @($recallRows)) {
            $assignedText = If ($row.IsAssigned -eq $true) { 'Yes' } Else { 'No. This policy enforces nothing.' }
            $rows.Add([PSCustomObject]@{
                    Name  = "$($row.PolicyName)"
                    Prop  = [PSCustomObject]@{
                        'Node'           = "$($row.Node)"
                        'Observed Value' = "$($row.Value)"
                        'CSP Scope'      = "$($row.Scope)"
                        'Surface'        = "$($row.Surface)"
                        'Assigned'       = $assignedText
                        'Identifier'     = "$($row.DefinitionId)"
                        'Match Method'   = "$($row.MatchMethod)"
                        'Policy Id'      = "$($row.PolicyId)"
                        'Hardware Scope' = $hardwareDisclosure
                    }
                    State = ''
                }) | Out-Null
        }

        $conflicted = @($nodeStates | Where-Object { $_.IsConflicted })
        $assignedRowCount = @($recallRows | Where-Object { $_.IsAssigned -eq $true }).Count
        $unassignedRowCount = @($recallRows | Where-Object { $_.IsAssigned -ne $true }).Count

        $recallAllowed = ("$($allowState.EffectiveValue)" -eq '1')
        $recallDenied = ("$($allowState.EffectiveValue)" -eq '0')
        $snapshotsPermitted = ("$($snapshotState.EffectiveValue)" -eq '0')
        $snapshotsBlocked = ("$($snapshotState.EffectiveValue)" -eq '1')

        $dlpValue = "$($dlpState.EffectiveValue)"
        $dlpProviderSet = (-not [string]::IsNullOrWhiteSpace($dlpValue)) -and
            ($dlpValue -notin @('NotConfigured', 'Conflicted', 'NotReadable'))

        $captureExposed = ($recallAllowed -or $snapshotsPermitted) -and (-not $snapshotsBlocked)

        $key = If ($conflicted.Count -gt 0) { 'RecallPolicyConflicted' }
        ElseIf ($captureExposed -and (-not $dlpProviderSet)) { 'RecallEnabledWithoutDlpProvider' }
        ElseIf ($captureExposed -and $dlpProviderSet) { 'RecallEnabledWithDlpProvider' }
        ElseIf (($assignedRowCount -eq 0) -and ($unassignedRowCount -gt 0)) { 'RecallConfiguredButUnassigned' }
        ElseIf ($recallDenied -or $snapshotsBlocked) { $null }
        Else { 'RecallGovernanceNotConfigured' }

        If ($null -eq $key) { Return $null }

        $finding.AffectedObjects = $rows
        If ($key -in @('RecallEnabledWithDlpProvider')) { Return $null }

        Return $finding
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Intune configuration policy is not available to this tenant'
                    Prop  = [PSCustomObject]@{ 'Detail' = "$($_.Exception.Message)" }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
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

Return Inspect-WindowsRecallGovernance
