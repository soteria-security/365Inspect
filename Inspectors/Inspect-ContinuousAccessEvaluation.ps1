$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Get-CaePolicyList {
    $policies = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies"
    $preferHeader = @{ 'Prefer' = 'include-unknown-enum-members' }

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri -Headers $preferHeader
        Foreach ($item in @($page.Value)) { $policies.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @($policies)
}

Function Get-CaeSessionMode {
    Param($Policy)

    If ($null -eq $Policy) { Return $null }
    $controls = $Policy.sessionControls
    If ($null -eq $controls) { Return $null }
    $cae = $controls.continuousAccessEvaluation
    If ($null -eq $cae) { Return $null }
    $mode = "$($cae.mode)"
    If ([string]::IsNullOrWhiteSpace($mode)) { Return $null }
    Return $mode
}

Function Get-CaePolicyScope {
    Param($Policy)

    $includedUsers = @($Policy.conditions.users.includeUsers)
    $includedGroups = @(@($Policy.conditions.users.includeGroups) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
    $includedRoles = @(@($Policy.conditions.users.includeRoles) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
    $excludedUsers = @(@($Policy.conditions.users.excludeUsers) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
    $excludedGroups = @(@($Policy.conditions.users.excludeGroups) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
    $excludedRoles = @(@($Policy.conditions.users.excludeRoles) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })

    [PSCustomObject]@{
        TargetsAllUsers = ($includedUsers -contains 'All')
        IncludeSummary  = "$(@($includedUsers | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") }).Count) user entry(s), $($includedGroups.Count) group(s), $($includedRoles.Count) directory role(s)"
        ExcludeSummary  = "$($excludedUsers.Count) user(s), $($excludedGroups.Count) group(s), $($excludedRoles.Count) directory role(s)"
        ExclusionCount  = $excludedUsers.Count + $excludedGroups.Count + $excludedRoles.Count
    }
}

Function Inspect-ContinuousAccessEvaluation {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - continuous access evaluation'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Continuous access evaluation is configured as a Conditional Access session control, which requires Microsoft Entra ID P1 or higher. Critical event evaluation remains available in any tenant without that licence.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        $sovereignClouds = @('graph.microsoft.us', 'dod-graph.microsoft.us', 'microsoftgraph.chinacloudapi.cn')
        $graphEndpoint = "$(@($global:graphURI))".ToLower().Trim()
        $legacyAssessable = (-not ($sovereignClouds -contains $graphEndpoint))

        $legacyState = $null
        $legacyNote = 'Microsoft does not offer the legacy continuous access evaluation policy endpoint in this national cloud, so the pre-migration setting was not assessed.'

        If ($legacyAssessable) {
            $legacyNote = 'No legacy continuous access evaluation setting exists in this tenant. Microsoft documents that state as a tenant which configured nothing in the previous experience and is automatically enabled for continuous access evaluation.'
            $errorMark = $Error.Count
            Try {
                $legacyState = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/continuousAccessEvaluationPolicy"
            }
            Catch {
                If ((Get-ApiErrorStatus -ErrorRecord $_) -ne 404) { Throw }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }

        $legacyRestricted = $false
        $legacyEnabled = $true
        $legacyScopedUsers = @()
        $legacyScopedGroups = @()

        If ($null -ne $legacyState) {
            $legacyEnabled = ($legacyState.isEnabled -eq $true)
            $legacyScopedUsers = @(@($legacyState.users) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            $legacyScopedGroups = @(@($legacyState.groups) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            $legacyRestricted = ((-not $legacyEnabled) -or ($legacyScopedUsers.Count -gt 0) -or ($legacyScopedGroups.Count -gt 0))
            $legacyNote = "Legacy setting present. isEnabled = $($legacyState.isEnabled), migrate = $($legacyState.migrate)."
        }

        $policies = @(Get-CaePolicyList)

        $disabledTenantWide = [System.Collections.Generic.List[Object]]::new()
        $disabledScoped = [System.Collections.Generic.List[Object]]::new()
        $unreadableMode = [System.Collections.Generic.List[Object]]::new()
        $stagedDisable = [System.Collections.Generic.List[Object]]::new()

        Foreach ($policy in $policies) {
            $mode = Get-CaeSessionMode -Policy $policy
            If ([string]::IsNullOrWhiteSpace("$mode")) { Continue }

            $state = "$($policy.state)"
            $scope = Get-CaePolicyScope -Policy $policy
            $entry = [PSCustomObject]@{
                Policy = $policy
                Name   = "$($policy.displayName)"
                State  = $state
                Mode   = "$mode"
                Scope  = $scope
            }

            If ("$mode" -eq 'unknownFutureValue') { $unreadableMode.Add($entry); Continue }
            If ("$mode" -ne 'disabled') { Continue }

            If ($state -ne 'enabled') { $stagedDisable.Add($entry); Continue }
            If ($scope.TargetsAllUsers) { $disabledTenantWide.Add($entry) } Else { $disabledScoped.Add($entry) }
        }

        $stagedSummary = $(If ($stagedDisable.Count -eq 0) {
                'None'
            }
            Else {
                (@($stagedDisable | ForEach-Object { "$($_.Name) [$($_.State)]" }) -join '; ')
            })

        If ($disabledTenantWide.Count -gt 0 -or $disabledScoped.Count -gt 0) {
            $active = $(If ($disabledTenantWide.Count -gt 0) { $disabledTenantWide } Else { $disabledScoped })

            Foreach ($entry in $active) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($entry.Name)"
                        Prop  = [PSCustomObject]@{
                            'PolicyState'           = "$($entry.State)"
                            'ContinuousAccessMode'  = "$($entry.Mode)"
                            'TargetsAllUsers'       = $entry.Scope.TargetsAllUsers
                            'IncludedPrincipals'    = "$($entry.Scope.IncludeSummary)"
                            'ExcludedPrincipals'    = "$($entry.Scope.ExcludeSummary)"
                            'LegacySetting'         = $legacyNote
                            'StagedDisablePolicies' = $stagedSummary
                            'Consequence'           = 'Continuous access evaluation is switched off for the principals this policy covers. Exchange Online, SharePoint Online, Teams, and Microsoft Graph revert to honouring access tokens until they expire, so account disablement, password reset, explicit token revocation, and high user risk stop being enforced in near real time for those users.'
                        }
                        State = ''
                    })
            }

            Foreach ($entry in $unreadableMode) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($entry.Name)"
                        Prop  = [PSCustomObject]@{
                            'PolicyState'          = "$($entry.State)"
                            'ContinuousAccessMode' = 'unknownFutureValue'
                            'ReadStatus'           = 'Unreadable. This inspector sent the Prefer include-unknown-enum-members request header and Microsoft Graph still returned an unrecognised enumeration member, so the configured mode of this policy could not be determined.'
                        }
                        State = ''
                    })
            }

            Return $finding
        }

        If ($legacyRestricted) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Legacy continuous access evaluation policy'
                    Prop  = [PSCustomObject]@{
                        'IsEnabled'              = $legacyEnabled
                        'ScopedUserCount'        = $legacyScopedUsers.Count
                        'ScopedGroupCount'       = $legacyScopedGroups.Count
                        'MigrateFlag'            = "$($legacyState.migrate)"
                        'ConditionalAccessState' = 'No Conditional Access policy configures the continuous access evaluation session control, so the legacy setting remains the authoritative configuration for this tenant.'
                        'Consequence'            = 'Continuous access evaluation is not enabled for every user. Microsoft documents that an empty users collection and an empty groups collection mean all principals are in scope, so a populated collection or a disabled setting restricts the population that receives near real time revocation.'
                    }
                    State = ''
                })
            Return $finding
        }

        If ($unreadableMode.Count -gt 0) {
            Foreach ($entry in $unreadableMode) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($entry.Name)"
                        Prop  = [PSCustomObject]@{
                            'PolicyState'          = "$($entry.State)"
                            'ContinuousAccessMode' = 'unknownFutureValue'
                            'TargetsAllUsers'      = $entry.Scope.TargetsAllUsers
                            'RequestHeaderSent'    = 'Prefer: include-unknown-enum-members'
                            'ReadStatus'           = 'Unreadable. Microsoft Graph returned an enumeration member that this inspector does not recognise even with the opt-in header applied, which means Microsoft has added a continuous access evaluation mode after this inspector was authored.'
                            'Consequence'          = 'The effective continuous access evaluation behaviour of this policy cannot be determined from Microsoft Graph. It is reported for review rather than assumed to be safe.'
                        }
                        State = ''
                    })
            }
            Return $null
        }

        Return $null
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - continuous access evaluation'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Microsoft Graph reported that this tenant is not entitled to the Conditional Access policy surface. Confirm Microsoft Entra ID P1 or higher coverage, then re-run this inspector.'
                        'ApiResponse'     = "$($_.Exception.Message)"
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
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

return Inspect-ContinuousAccessEvaluation
