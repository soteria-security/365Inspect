$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-SecureBootCertificateStatus {
    Try {
        # SOTERIA-VERIFIED 2026-10-21: the Intune service rejects a deviceManagement read on a
        # tenant with no Intune entitlement, and the refusal arrives as a Graph 401 wrapping an
        # Intune "Forbidden" body carrying no licence wording, so Test-LicenseBlockedError cannot
        # classify it and the inspector surfaced as Errored and dropped out of the score. The
        # catalogue answers the licensing question before the call, which a 401 cannot: widening
        # the classifier instead would mask a genuine missing permission.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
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

        # Detects whether the tenant evaluates hardware-attested boot integrity on Windows devices.
        #
        # Evidence path rationale:
        #   managedDevice.deviceHealthAttestationState is not populated in Graph v1.0. It returns null on
        #   LIST and on per-device GET even for devices that are confirmed in policy scope and confirmed
        #   attesting (a tenant evaluating the DHA-backed BitLockerEnabled setting still returns null).
        #   deviceCompliancePolicySettingStateSummaries is the working path for attested setting state.
        #
        # Two complementary sources:
        #   deviceCompliancePolicies              -> configured intent
        #   deviceCompliancePolicySettingStateSummaries -> what Intune is actually evaluating
        #   A setting configured in policy but absent from the summaries indicates an assignment gap.
        #
        # Refs:
        #   https://learn.microsoft.com/en-us/graph/api/intune-deviceconfig-devicecompliancesettingstate-list
        #   https://learn.microsoft.com/en-us/intune/device-security/compliance/ref-windows-settings
        #   https://learn.microsoft.com/en-us/intune/device-management/reports/overview

        $graphRoot = "https://$($global:graphURI)/v1.0"

        # Boot-integrity settings. Summary IDs follow the pattern <PolicyType>.<PropertyName> in PascalCase.
        # Matched by case-insensitive suffix rather than exact string, because the summary ID casing for
        # settings not present in a given tenant cannot be confirmed in advance.
        $bootIntegrity = [ordered]@{
            'secureBootEnabled'                   = 'SecureBootEnabled'
            'codeIntegrityEnabled'                = 'CodeIntegrityEnabled'
            'earlyLaunchAntiMalwareDriverEnabled' = 'EarlyLaunchAntiMalwareDriverEnabled'
        }

        # --- Evaluated settings (what Intune is actually measuring) -------------------------------------
        $summaries = @{}
        Try {
            $sResp = Invoke-MgGraphRequest -Method GET -ErrorAction Stop `
                -Uri "$($graphRoot)/deviceManagement/deviceCompliancePolicySettingStateSummaries"
            while ($true) {
                foreach ($s in $sResp.value) {
                    if ($s.id -like 'Windows10CompliancePolicy.*') { $summaries[$s.id] = $s }
                }
                $sNext = $sResp.'@odata.nextLink'
                if (-not $sNext) { break }
                $sResp = Invoke-MgGraphRequest -Method GET -Uri $sNext -ErrorAction Stop
            }
        }
        Catch {
            Write-Warning "Unable to enumerate compliance setting state summaries: $($_.Exception.Message)"
            Return $null
        }

        Function Get-SummaryFor {
            Param([String]$SettingSuffix)
            foreach ($key in $summaries.Keys) {
                if ($key -imatch "\.$([Regex]::Escape($SettingSuffix))$") { Return $summaries[$key] }
            }
            Return $null
        }

        # --- Configured intent (what policies declare) --------------------------------------------------
        $policies = [System.Collections.Generic.List[Object]]::new()
        Try {
            $pResp = Invoke-MgGraphRequest -Method GET -ErrorAction Stop `
                -Uri "$($graphRoot)/deviceManagement/deviceCompliancePolicies"
            while ($true) {
                foreach ($p in $pResp.value) {
                    if ($p.'@odata.type' -eq '#microsoft.graph.windows10CompliancePolicy') { $policies.Add($p) }
                }
                $pNext = $pResp.'@odata.nextLink'
                if (-not $pNext) { break }
                $pResp = Invoke-MgGraphRequest -Method GET -Uri $pNext -ErrorAction Stop
            }
        }
        Catch {
            Write-Warning "Unable to enumerate Windows compliance policies: $($_.Exception.Message)"
            Return $null
        }

        if ($policies.Count -eq 0) {
            # No Windows compliance policy at all. Boot integrity cannot be evaluated by definition.
            $finding.AffectedObjects = @([PSCustomObject]@{
                    Name  = 'Tenant'
                    Prop  = [PSCustomObject]@{
                        'Scope'          = 'All Windows devices'
                        'ConfiguredIn'   = 'No Windows compliance policy exists'
                        'BeingEvaluated' = 'No'
                        'Action'         = 'Soteria recommends creating a Windows compliance policy that requires Secure Boot, code integrity, and early launch antimalware driver protection, and assigning it to all Windows devices.'
                    }
                    State = ''
                })
            Return $finding
        }

        # Assignment counts per policy, so an unassigned policy is not mistaken for coverage.
        $assignmentCounts = @{}
        foreach ($p in $policies) {
            $errorMark = $Error.Count
            Try {
                $aResp = Invoke-MgGraphRequest -Method GET -ErrorAction Stop `
                    -Uri "$($graphRoot)/deviceManagement/deviceCompliancePolicies/$($p.id)/assignments"
                $assignmentCounts[$p.id] = @($aResp.value).Count
            }
            Catch {
                $assignmentCounts[$p.id] = -1
                Write-Verbose "Assignment enumeration failed for policy $($p.id): $($_.Exception.Message)"
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }

        # --- Evaluation ---------------------------------------------------------------------------------
        $rows = [System.Collections.Generic.List[Object]]::new()
        $coveredCount = 0

        foreach ($prop in $bootIntegrity.Keys) {
            $suffix = $bootIntegrity[$prop]
            $summary = Get-SummaryFor -SettingSuffix $suffix

            $configuredIn = @($policies | Where-Object { $_.$prop -eq $true })
            $assignedIn = @($configuredIn | Where-Object { $assignmentCounts[$_.id] -gt 0 })

            $isCovered = ($null -ne $summary) -and ($assignedIn.Count -gt 0)
            if ($isCovered) { $coveredCount++ }

            $status = if ($isCovered) { 'Evaluated' }
            elseif ($configuredIn.Count -gt 0 -and $assignedIn.Count -eq 0) { 'Configured but unassigned' }
            elseif ($configuredIn.Count -gt 0) { 'Configured but not evaluated' }
            else { 'Not configured' }

            $action = switch ($status) {
                'Evaluated' { 'No action required. Review the non-compliant device count.' }
                'Configured but unassigned' { "Soteria recommends assigning the policy that sets $($suffix) to the Windows device population." }
                'Configured but not evaluated' { "The setting is configured but Intune reports no evaluation state for it. Confirm the assignment targets active Windows devices and that devices have checked in since the policy was published." }
                default { "Soteria recommends enabling $($suffix) in an assigned Windows compliance policy so boot integrity is verified at the hardware level." }
            }

            $rows.Add([PSCustomObject]@{
                    Name  = $suffix
                    Prop  = [PSCustomObject]@{
                        'Setting'             = $suffix
                        'Status'              = $status
                        'ConfiguredInPolicy'  = if ($configuredIn.Count -gt 0) { ($configuredIn.displayName -join ', ') } else { 'None' }
                        'AssignedPolicyCount' = $assignedIn.Count
                        'CompliantDevices'    = if ($summary) { $summary.compliantDeviceCount }    else { 'N/A' }
                        'NonCompliantDevices' = if ($summary) { $summary.nonCompliantDeviceCount } else { 'N/A' }
                        'ErrorDevices'        = if ($summary) { $summary.errorDeviceCount }        else { 'N/A' }
                        'ConflictDevices'     = if ($summary) { $summary.conflictDeviceCount }     else { 'N/A' }
                        'Action'              = $action
                    }
                    State = ''
                })
        }

        if ($coveredCount -eq 0) {
            $finding.AffectedObjects = $rows
            Return $finding
        }

        if ($coveredCount -lt $bootIntegrity.Count) {
            $finding.AffectedObjects = @($rows | Where-Object { $_.Prop.Status -ne 'Evaluated' })
            Return $finding
        }

        # Fully covered. Report only if devices are actually failing.
        $failing = @($rows | Where-Object {
                ($_.Prop.NonCompliantDevices -is [int] -and $_.Prop.NonCompliantDevices -gt 0) -or
                ($_.Prop.ErrorDevices -is [int] -and $_.Prop.ErrorDevices -gt 0)
            })
        if ($failing.Count -gt 0) {
            $finding.AffectedObjects = $failing
            Return $finding
        }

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

Return Inspect-SecureBootCertificateStatus
