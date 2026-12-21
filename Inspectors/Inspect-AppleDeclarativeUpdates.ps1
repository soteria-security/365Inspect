$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-AppleDeclarativeUpdates {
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

        $userEnrollmentTypes = @('userEnrollment', 'appleUserEnrollment', 'appleUserEnrollmentWithServiceAccount', 'appleAccountDrivenUserEnrollment')
        $legacyTypes = @('#microsoft.graph.iosUpdateConfiguration', '#microsoft.graph.macOSSoftwareUpdateConfiguration')
        $softwareUpdateDomain = 'com.apple.softwareupdate'

        Function Get-AppleUpdateCollection {
            Param([string]$Uri)
            $items = [System.Collections.Generic.List[Object]]::new()
            $query = (Invoke-GraphRequest -Method GET -Uri $Uri)
            if ($null -ne $query.Value) { $items.AddRange($query.Value) }
            while ($null -ne $query.'@odata.nextlink') {
                $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
                if ($null -ne $query.Value) { $items.AddRange($query.Value) }
            }
            return $items
        }

        $devices = Get-AppleUpdateCollection -Uri "https://$($global:graphURI)/beta/deviceManagement/managedDevices?`$select=id,deviceName,operatingSystem,managedDeviceOwnerType,deviceEnrollmentType"

        $qualifying = @($devices | Where-Object {
                "$($_.managedDeviceOwnerType)" -eq 'company' -and ($userEnrollmentTypes -notcontains "$($_.deviceEnrollmentType)")
            })

        $platforms = @(
            [PSCustomObject]@{ Key = 'iOS'; Label = 'iOS/iPadOS'; OsMatch = '^(iOS|iPadOS)$'; LegacyType = '#microsoft.graph.iosUpdateConfiguration'; PlatformMatch = 'ios|iPadOS' }
            [PSCustomObject]@{ Key = 'macOS'; Label = 'macOS'; OsMatch = '^macOS$'; LegacyType = '#microsoft.graph.macOSSoftwareUpdateConfiguration'; PlatformMatch = 'macOS' }
        )

        $inScope = @($platforms | Where-Object {
                $p = $_
                @($qualifying | Where-Object { "$($_.operatingSystem)" -match $p.OsMatch }).Count -gt 0
            })

        If ($inScope.Count -eq 0) { Return $null }

        $legacyPolicies = @(Get-AppleUpdateCollection -Uri "https://$($global:graphURI)/beta/deviceManagement/deviceConfigurations" |
            Where-Object { $legacyTypes -contains "$($_.'@odata.type')" })

        $catalogPolicies = @(Get-AppleUpdateCollection -Uri "https://$($global:graphURI)/beta/deviceManagement/configurationPolicies" |
            Where-Object { "$($_.platforms)" -match 'ios|iPadOS|macOS' })

        $ddmPolicies = [System.Collections.Generic.List[Object]]::new()
        foreach ($policy in $catalogPolicies) {
            $settings = @()
            $errorMark = $Error.Count
            Try {
                $settings = @(Get-AppleUpdateCollection -Uri "https://$($global:graphURI)/beta/deviceManagement/configurationPolicies/$($policy.id)/settings")
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                continue
            }
            # Invoke-GraphRequest returns a [Hashtable]. A Hashtable's PSObject.Properties are its
            # own .NET members (Count, Keys, Values, ...), never the response fields, so the
            # property-bag test that used to guard this line was always false, $settingIds was
            # always empty, and no policy could ever be recognised as declarative. Dot access
            # works on a Hashtable and a PSObject alike and yields $null for an absent field.
            $settingIds = @($settings | ForEach-Object {
                    if ($null -ne $_.settingInstance) { "$($_.settingInstance.settingDefinitionId)" }
                } | Where-Object { $_ })

            $updateSettingIds = @($settingIds | Where-Object { $_ -like "*$softwareUpdateDomain*" })
            If ($updateSettingIds.Count -eq 0) { continue }

            $ddmPolicies.Add([PSCustomObject]@{
                    Id          = "$($policy.id)"
                    Name        = "$($policy.name)"
                    Platforms   = "$($policy.platforms)"
                    SettingIds  = @($updateSettingIds | Select-Object -Unique)
                }) | Out-Null
        }

        Function Get-AppleAssignmentState {
            Param([string]$Uri)
            $assignments = @()
            Try { $assignments = @(Get-AppleUpdateCollection -Uri $Uri) } Catch { return $null }
            $targeted = @($assignments | Where-Object {
                    $t = $_.target
                    $null -ne $t -and "$($t.'@odata.type')" -ne '#microsoft.graph.exclusionGroupAssignmentTarget'
                })
            # Same Hashtable hazard as above. The emptiness test alone is correct and sufficient:
            # an absent field dot-accesses to $null, which stringifies to '' and is caught here.
            $filtered = @($targeted | Where-Object {
                    $t = $_.target
                    -not [string]::IsNullOrWhiteSpace("$($t.deviceAndAppManagementAssignmentFilterId)")
                })
            return [PSCustomObject]@{
                Total      = $assignments.Count
                Including  = $targeted.Count
                Filtered   = $filtered.Count
            }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $platformStates = @{}

        foreach ($platform in $inScope) {
            $deviceCount = @($qualifying | Where-Object { "$($_.operatingSystem)" -match $platform.OsMatch }).Count

            $platformDdm = @($ddmPolicies | Where-Object { "$($_.Platforms)" -match $platform.PlatformMatch })
            $assignedDdm = [System.Collections.Generic.List[string]]::new()
            foreach ($p in $platformDdm) {
                $assignState = Get-AppleAssignmentState -Uri "https://$($global:graphURI)/beta/deviceManagement/configurationPolicies/$($p.Id)/assignments"
                If ($null -ne $assignState -and $assignState.Including -gt 0) {
                    $assignedDdm.Add("$($p.Name) (settings: $($p.SettingIds -join ', '); assignments: $($assignState.Including), filtered: $($assignState.Filtered))") | Out-Null
                }
            }

            $platformLegacy = @($legacyPolicies | Where-Object { "$($_.'@odata.type')" -eq $platform.LegacyType })
            $assignedLegacy = [System.Collections.Generic.List[string]]::new()
            foreach ($p in $platformLegacy) {
                $assignState = Get-AppleAssignmentState -Uri "https://$($global:graphURI)/beta/deviceManagement/deviceConfigurations/$($p.id)/assignments"
                If ($null -ne $assignState -and $assignState.Including -gt 0) {
                    $assignedLegacy.Add("$($p.displayName) (assignments: $($assignState.Including), filtered: $($assignState.Filtered))") | Out-Null
                }
            }

            $platformState = if ($assignedDdm.Count -gt 0) { 'Declarative' }
            elseif ($assignedLegacy.Count -gt 0) { 'LegacyOnly' }
            else { 'None' }

            $platformStates[$platform.Key] = $platformState

            If ($platformState -eq 'Declarative') { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($platform.Label): $(if ($platformState -eq 'LegacyOnly') { 'legacy software update policy only' } else { 'no assigned software update policy' })"
                    Prop  = [PSCustomObject]@{
                        'Qualifying Devices'           = "$deviceCount"
                        'Qualifying Definition'        = 'Company-owned devices not enrolled through a user-enrollment method. Microsoft supports declarative software updates on Device Enrollment and Automated Device Enrollment, so both are counted. Personally owned devices and the user-enrollment types are out of scope and are not counted.'
                        'Platform Minimums'            = 'Declarative software update policies require iOS/iPadOS 17.0 or later and macOS 14.0 or later. Devices below those versions cannot receive this enforcement and are counted here but cannot be remediated by policy alone.'
                        'Declarative Policies Assigned' = if ($assignedDdm.Count -gt 0) { ($assignedDdm -join '; ') } else { 'None' }
                        'Legacy Policies Assigned'     = if ($assignedLegacy.Count -gt 0) { ($assignedLegacy -join '; ') } else { 'None' }
                        'Declarative Policies Present But Unassigned' = "$(@($platformDdm).Count - $assignedDdm.Count)"
                        'Legacy Policies Present But Unassigned'      = "$(@($platformLegacy).Count - $assignedLegacy.Count)"
                        'Setting Resolution'           = "Settings-catalog policies were matched at runtime on the Apple payload domain $softwareUpdateDomain. No setting identifier is hardcoded."
                        'Deprecation Source'           = 'Message Center notice MC1470869 states the legacy Apple software update user interface is removed in the Intune October 2026 (2610) service release. That date is a Message Center commitment and is not corroborated on Microsoft Learn.'
                    }
                    State = ''
                }) | Out-Null
        }

        $inScopeKeys = @($inScope | ForEach-Object { $_.Key })
        foreach ($platform in @($platforms | Where-Object { $inScopeKeys -notcontains $_.Key })) {
            $rows.Add([PSCustomObject]@{
                    Name  = "$($platform.Label): not applicable"
                    Prop  = [PSCustomObject]@{
                        'Qualifying Devices' = '0'
                        'Reason'             = 'No company-owned Automated Device Enrollment devices of this platform are enrolled, so declarative software update enforcement does not apply.'
                    }
                    State = ''
                }) | Out-Null
        }

        If ($rows.Count -eq 0 -or @($rows | Where-Object { $_.Name -notmatch 'not applicable' }).Count -eq 0) { Return $null }

        $gapped = @($platformStates.Keys | Where-Object { "$($platformStates[$_])" -ne 'Declarative' } | Sort-Object)
        If ($gapped.Count -eq 0) { Return $null }

        $gappedStates = @($gapped | ForEach-Object { "$($platformStates[$_])" })
        $state = if ($gappedStates -contains 'None') { 'NoUpdateEnforcement' } else { 'LegacyOnlyEnforcement' }
        $scope = if ($gapped.Count -gt 1) { 'BothPlatforms' }
        elseif ($gapped -contains 'iOS') { 'iOS' }
        else { 'MacOS' }
        $key = "$scope$state"

        $platformDetail = @($gapped | ForEach-Object {
                $friendly = if ($_ -eq 'iOS') { 'iOS/iPadOS' } else { 'macOS' }
                $verdict = if ("$($platformStates[$_])" -eq 'None') { 'no assigned software update policy' } else { 'legacy software update policy only' }
                "$($friendly): $verdict"
            }) -join '; '

        $finding.AffectedObjects = $rows
        If ($key -eq 'Unlicensed') { Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'; Return $finding }

        Return $finding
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

Return Inspect-AppleDeclarativeUpdates
