$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Get-GsaCompliantNetworkLocationId {
    $locations = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/beta/identity/conditionalAccess/namedLocations"

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri
        Foreach ($item in @($page.Value)) { $locations.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @(@($locations) | Where-Object { "$($_.'@odata.type')" -match 'compliantNetworkNamedLocation' } | ForEach-Object { "$($_.id)" })
}

Function Get-GsaDependentBlockPolicy {
    Param([string[]] $LocationId)

    $policies = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/policies"

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri
        Foreach ($item in @($page.Value)) { $policies.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @(@($policies) | Where-Object {
            $excluded = @($_.conditions.locations.excludeLocations)
            ("$($_.state)" -eq 'enabled') -and
            (@($_.grantControls.builtInControls) -contains 'block') -and
            (@($excluded | Where-Object { $LocationId -contains "$_" }).Count -gt 0)
        })
}

Function Inspect-GlobalSecureAccessState {
    Try {
        $sovereignClouds = @{
            'graph.microsoft.us'              = 'GCC High (US Government L4)'
            'dod-graph.microsoft.us'          = 'DoD (US Government L5)'
            'microsoftgraph.chinacloudapi.cn' = 'China operated by 21Vianet'
        }
        $graphEndpoint = "$(@($global:graphURI))".ToLower().Trim()

        If ($sovereignClouds.ContainsKey($graphEndpoint)) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Global Secure Access service state'
                    Prop  = [PSCustomObject]@{
                        'Status'              = 'Not available in this national cloud'
                        'Cloud'               = $sovereignClouds[$graphEndpoint]
                        'GraphEndpoint'       = $graphEndpoint
                        'ApiAvailability'     = 'Microsoft documents Global Secure Access as available in the US Government Community Cloud (GCC) but not yet supported in GCC High, the Department of Defense cloud, or other government or sovereign cloud environments. The Graph networkAccess API is published for US Government L4 and L5 and is not published for China operated by 21Vianet, so endpoint reachability alone does not indicate the service is offered.'
                        'Consequence'         = 'Global Secure Access signaling and traffic forwarding state are not assessable in this tenant because the service is not offered in this cloud.'
                    }
                    State = ''
                })
            Return $finding
        }

        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalog))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Global Secure Access service state'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable Global Secure Access and the compliant network check, then re-run this inspector.'
                    }
                    State = ''
                })
            Return $finding
        }

        $signalingStatus = 'notProvisioned'
        $errorMark = $Error.Count
        Try {
            $settings = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/networkAccess/settings/conditionalAccess"
            $signalingStatus = "$($settings.signalingStatus)"
        }
        Catch {
            If ((Get-ApiErrorStatus -ErrorRecord $_) -notin @(403, 404)) { Throw }
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $profiles = @()
        $errorMark = $Error.Count
        Try {
            $profileResponse = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/networkAccess/forwardingProfiles"
            $profiles = @($profileResponse.Value)
        }
        Catch {
            If ((Get-ApiErrorStatus -ErrorRecord $_) -notin @(403, 404)) { Throw }
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $profileSummary = If (@($profiles).Count -eq 0) {
            'No traffic forwarding profile was returned. The tenant is most likely not onboarded to Global Secure Access.'
        }
        Else {
            (@($profiles) | ForEach-Object { "$($_.trafficForwardingType) = $($_.state)" }) -join '; '
        }

        $compliantLocationIds = @(Get-GsaCompliantNetworkLocationId)
        $dependentPolicies = @()
        If ($compliantLocationIds.Count -gt 0) {
            $dependentPolicies = @(Get-GsaDependentBlockPolicy -LocationId $compliantLocationIds)
        }

        $signalingEnabled = ($signalingStatus -eq 'enabled')

        If ((-not $signalingEnabled) -and $dependentPolicies.Count -gt 0) {
            Foreach ($policy in $dependentPolicies) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($policy.displayName)"
                        Prop  = [PSCustomObject]@{
                            'PolicyState'          = "$($policy.state)"
                            'SignalingStatus'      = $signalingStatus
                            'TrafficForwarding'    = $profileSummary
                            'Dependency'           = 'This enforced policy blocks every network location except the compliant network location, but Conditional Access signaling for Global Secure Access is not enabled.'
                            'Consequence'          = 'Microsoft documents this combination as able to block targeted end users from the resources the policy covers. Delete or disable the dependent policy before leaving signaling off, or re-enable signaling.'
                        }
                        State = ''
                    })
            }
            Return $finding
        }

        If ($signalingEnabled -and $dependentPolicies.Count -eq 0) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Global Secure Access Conditional Access signaling'
                    Prop  = [PSCustomObject]@{
                        'SignalingStatus'          = $signalingStatus
                        'TrafficForwarding'        = $profileSummary
                        'CompliantNetworkLocation' = $(If ($compliantLocationIds.Count -gt 0) { "Present ($($compliantLocationIds.Count) location object(s))" } Else { 'Not present' })
                        'ConsumingPolicies'        = 'None. No enabled Conditional Access policy blocks access from outside the compliant network location.'
                        'AssessmentScope'          = 'Service state only. This inspector did not evaluate which devices run the Global Secure Access client, and client coverage is not assessable through Microsoft Graph.'
                    }
                    State = ''
                })
            Return $finding
        }

        Return $null
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Global Secure Access service state'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Microsoft Graph reported that this tenant is not entitled to the Global Secure Access network access APIs. Confirm Microsoft Entra ID P1 or higher coverage, then re-run this inspector.'
                        'ApiResponse'     = "$($_.Exception.Message)"
                    }
                    State = ''
                })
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

return Inspect-GlobalSecureAccessState
