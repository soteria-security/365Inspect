$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Get-CompliantNetworkLocationId {
    $locations = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/beta/identity/conditionalAccess/namedLocations"

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri
        Foreach ($item in @($page.Value)) { $locations.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @(@($locations) | Where-Object { "$($_.'@odata.type')" -match 'compliantNetworkNamedLocation' } | ForEach-Object { "$($_.id)" })
}

Function Get-ConditionalAccessPolicyList {
    $policies = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/policies"

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri
        Foreach ($item in @($page.Value)) { $policies.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @($policies)
}

Function Inspect-CompliantNetworkCA {
    Try {
        $sovereignClouds = @{
            'graph.microsoft.us'              = 'GCC High (US Government L4)'
            'dod-graph.microsoft.us'          = 'DoD (US Government L5)'
            'microsoftgraph.chinacloudapi.cn' = 'China operated by 21Vianet'
        }
        $graphEndpoint = "$(@($global:graphURI))".ToLower().Trim()

        If ($sovereignClouds.ContainsKey($graphEndpoint)) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Global Secure Access compliant network check'
                    Prop  = [PSCustomObject]@{
                        'Status'              = 'Not available in this national cloud'
                        'Cloud'               = $sovereignClouds[$graphEndpoint]
                        'GraphEndpoint'       = $graphEndpoint
                        'ServiceAvailability' = 'Global Secure Access is available in the global service and in GCC. Microsoft does not offer it in GCC High, DoD, or China operated by 21Vianet.'
                        'Consequence'         = 'The tenant cannot hold the compliant network capability, so no compliant network Conditional Access policy can exist to assess.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement '' -Reason Cloud
            Return $finding
        }

        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Global Secure Access compliant network check'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable Conditional Access and the Global Secure Access compliant network check, then re-run this inspector.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        $compliantLocationIds = @(Get-CompliantNetworkLocationId)

        If ($compliantLocationIds.Count -eq 0) { Return $null }

        $policies = @(Get-ConditionalAccessPolicyList)

        $blockVariant = @(@($policies) | Where-Object {
                $excluded = @($_.conditions.locations.excludeLocations)
                (@($_.grantControls.builtInControls) -contains 'block') -and
                (@($excluded | Where-Object { $compliantLocationIds -contains "$_" }).Count -gt 0)
            })

        If ($blockVariant.Count -eq 0) { Return $null }

        $enforced = @(@($blockVariant) | Where-Object { "$($_.state)" -eq 'enabled' })

        If ($enforced.Count -eq 0) {
            Foreach ($policy in $blockVariant) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($policy.displayName)"
                        Prop  = [PSCustomObject]@{
                            'State'             = "$($policy.state)"
                            'GrantControls'     = (@($policy.grantControls.builtInControls) -join ', ')
                            'ExcludedLocations' = (@($policy.conditions.locations.excludeLocations) -join ', ')
                            'EnforcementStatus' = 'Not enforcing. The policy references the compliant network location but is report-only or disabled, so no sign-in is blocked by it.'
                        }
                        State = ''
                    })
            }
            Return $null
        }

        $intuneApplications = @{}
        $servicePrincipalFilter = "`$filter=displayName eq 'Microsoft Intune' or displayName eq 'Microsoft Intune Enrollment'&`$select=appId,displayName"
        $servicePrincipals = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/servicePrincipals?$servicePrincipalFilter"
        Foreach ($principal in @($servicePrincipals.Value)) {
            $intuneApplications["$($principal.appId)"] = "$($principal.displayName)"
        }

        $breakGlassGaps = 0
        $intuneGaps = 0

        Foreach ($policy in $enforced) {
            $excludedUsers = @(@($policy.conditions.users.excludeUsers) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            $excludedGroups = @(@($policy.conditions.users.excludeGroups) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            $excludedRoles = @(@($policy.conditions.users.excludeRoles) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            $principalExclusionCount = $excludedUsers.Count + $excludedGroups.Count + $excludedRoles.Count

            $includedApplications = @($policy.conditions.applications.includeApplications)
            $excludedApplications = @($policy.conditions.applications.excludeApplications)
            $targetsAllResources = ($includedApplications -contains 'All')

            $missingIntuneExclusions = @()
            If ($targetsAllResources) {
                Foreach ($applicationId in @($intuneApplications.Keys)) {
                    If ($excludedApplications -notcontains $applicationId) {
                        $missingIntuneExclusions += "$($intuneApplications[$applicationId]) ($applicationId)"
                    }
                }
            }

            If ($principalExclusionCount -eq 0) { $breakGlassGaps += 1 }
            If ($missingIntuneExclusions.Count -gt 0) { $intuneGaps += 1 }

            $exclusionSummary = If ($principalExclusionCount -eq 0) {
                'None. No user, group, or role is excluded from this tenant-wide block.'
            }
            Else {
                "$($excludedUsers.Count) user(s), $($excludedGroups.Count) group(s), $($excludedRoles.Count) directory role(s) excluded"
            }

            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "$($policy.displayName)"
                    Prop  = [PSCustomObject]@{
                        'State'                  = "$($policy.state)"
                        'TargetsAllResources'    = $targetsAllResources
                        'PrincipalExclusions'    = $exclusionSummary
                        'MissingIntuneExclusion' = $(If ($missingIntuneExclusions.Count -eq 0) { 'None' } Else { ($missingIntuneExclusions -join '; ') })
                        'AssessmentScope'        = 'Policy configuration only. This inspector did not verify Global Secure Access signaling state, traffic forwarding profile state, or which devices run the Global Secure Access client. See Inspect-GlobalSecureAccessState for signaling and profile state.'
                    }
                    State = ''
                })
        }

        $discriminator = 'EnforcedCoverageUnverified'
        If ($intuneGaps -gt 0) { $discriminator = 'IntuneNotExcluded' }
        If ($breakGlassGaps -gt 0) { $discriminator = 'BreakGlassNotExcluded' }

        If ($discriminator -in @('EnforcedCoverageUnverified')) { Return $null }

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
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

return Inspect-CompliantNetworkCA
