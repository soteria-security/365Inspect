$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Get-ClePolicyList {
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

Function Get-CleNamedLocation {
    $locations = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/beta/identity/conditionalAccess/namedLocations"

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri
        Foreach ($item in @($page.Value)) { $locations.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @($locations)
}

Function Get-CleSessionMode {
    Param($Policy)

    If ($null -eq $Policy) { Return $null }
    $controls = $Policy.sessionControls
    If ($null -eq $controls) { Return $null }
    $cae = $controls.continuousAccessEvaluation
    If ($null -eq $cae) { Return $null }
    Return "$($cae.mode)"
}

Function Inspect-CAELocationEnforcement {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - continuous access evaluation location enforcement'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Location based Conditional Access policies require Microsoft Entra ID P1 or higher. Acquire the licence, then re-run this inspector.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        $rangeCeiling = 5000

        $locationIndex = @{}
        $rangeCount = @{}
        Foreach ($location in @(Get-CleNamedLocation)) {
            $locationId = "$($location.id)"
            $locationIndex[$locationId] = [PSCustomObject]@{
                DisplayName = "$($location.displayName)"
                Type        = "$($location.'@odata.type')" -replace '^#microsoft\.graph\.', ''
            }
            $rangeCount[$locationId] = @(@($location.ipRanges) | Where-Object { -not [string]::IsNullOrWhiteSpace("$($_.cidrAddress)") }).Count
        }

        $policies = @(Get-ClePolicyList)

        $strictPolicies = [System.Collections.Generic.List[Object]]::new()
        $nonEnforceable = [System.Collections.Generic.List[Object]]::new()
        $referencedIds = [System.Collections.Generic.List[String]]::new()

        Foreach ($policy in $policies) {
            If ("$($policy.state)" -ne 'enabled') { Continue }

            $included = @(@($policy.conditions.locations.includeLocations) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            $excluded = @(@($policy.conditions.locations.excludeLocations) | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            $allReferences = @($included + $excluded)
            If ($allReferences.Count -eq 0) { Continue }

            If ("$(Get-CleSessionMode -Policy $policy)" -eq 'strictLocation') { $strictPolicies.Add($policy) }

            $resolvedTypes = [System.Collections.Generic.List[String]]::new()
            $usesAllTrusted = $false
            Foreach ($reference in $allReferences) {
                $value = "$reference"
                If ($value -eq 'All') { Continue }
                If ($value -eq 'AllTrusted') { $usesAllTrusted = $true; Continue }
                $referencedIds.Add($value)
                If ($locationIndex.ContainsKey($value)) { $resolvedTypes.Add("$($locationIndex[$value].Type)") }
            }

            $ipBacked = @(@($resolvedTypes) | Where-Object { $_ -eq 'ipNamedLocation' })
            If ($usesAllTrusted -or (($resolvedTypes.Count -gt 0) -and ($ipBacked.Count -eq 0))) {
                $nonEnforceable.Add([PSCustomObject]@{
                        Policy         = $policy
                        Name           = "$($policy.displayName)"
                        UsesAllTrusted = $usesAllTrusted
                        Types          = @(@($resolvedTypes) | Sort-Object -Unique)
                        LocationNames  = @(@($allReferences) | ForEach-Object {
                                $value = "$_"
                                If ($locationIndex.ContainsKey($value)) { "$($locationIndex[$value].DisplayName)" } Else { $value }
                            })
                    })
            }
        }

        $uniqueReferenced = @(@($referencedIds) | Sort-Object -Unique)
        $referencedRangeTotal = 0
        Foreach ($locationId in $uniqueReferenced) {
            If ($rangeCount.ContainsKey($locationId)) { $referencedRangeTotal += [int]$rangeCount[$locationId] }
        }

        $gsaAssessable = $true
        $gsaNote = ''
        $nonMicrosoftProfiles = @()
        $errorMark = $Error.Count
        Try {
            $profileResponse = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/networkAccess/forwardingProfiles"
            $nonMicrosoftProfiles = @(@($profileResponse.Value) | Where-Object {
                    ("$($_.state)" -eq 'enabled') -and ("$($_.trafficForwardingType)" -ne 'm365')
                })
        }
        Catch {
            $gsaAssessable = $false
            $gsaNote = "Global Secure Access traffic forwarding state could not be read, so the strict location enforcement conflict could not be evaluated. Microsoft Graph returned: $($_.Exception.Message)"
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        If ($strictPolicies.Count -gt 0 -and $gsaAssessable -and $nonMicrosoftProfiles.Count -gt 0) {
            $profileSummary = (@($nonMicrosoftProfiles) | ForEach-Object { "$($_.trafficForwardingType) = $($_.state)" }) -join '; '

            Foreach ($policy in $strictPolicies) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($policy.displayName)"
                        Prop  = [PSCustomObject]@{
                            'PolicyState'            = "$($policy.state)"
                            'ContinuousAccessMode'   = 'strictLocation'
                            'ForwardingProfiles'     = $profileSummary
                            'Conflict'               = 'This policy strictly enforces location policies while Global Secure Access forwards traffic that is not Microsoft 365 traffic. Source IP restoration is not supported for those destinations, so the resource provider sees a Global Secure Access address rather than the user address.'
                            'Consequence'            = 'Microsoft documents that enabling strict location enforcement with Global Secure Access blocks access even when the user is in a trusted IP location. This is an availability risk for every user in scope of both configurations.'
                        }
                        State = ''
                    })
            }
            Return $finding
        }

        If ($referencedRangeTotal -gt $rangeCeiling) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Conditional Access location policy IP range total'
                    Prop  = [PSCustomObject]@{
                        'TotalIpRanges'          = $referencedRangeTotal
                        'MicrosoftCeiling'       = $rangeCeiling
                        'ReferencedLocations'    = $uniqueReferenced.Count
                        'LocationBreakdown'      = (@($uniqueReferenced | ForEach-Object {
                                    $name = $(If ($locationIndex.ContainsKey($_)) { "$($locationIndex[$_].DisplayName)" } Else { $_ })
                                    $count = $(If ($rangeCount.ContainsKey($_)) { $rangeCount[$_] } Else { 0 })
                                    "$name = $count range(s)"
                                }) -join '; ')
                        'Consequence'            = 'Microsoft documents that when the sum of all IP ranges specified in location policies exceeds 5,000, continuous access evaluation cannot enforce the user location change flow in real time and issues a one hour token instead. All other critical event evaluation continues.'
                        'GlobalSecureAccessRead' = $(If ($gsaAssessable) { 'Assessed' } Else { $gsaNote })
                    }
                    State = ''
                })
            Return $finding
        }

        If ($nonEnforceable.Count -gt 0) {
            Foreach ($entry in $nonEnforceable) {
                $reason = $(If ($entry.UsesAllTrusted) {
                        'This policy uses the All Trusted network condition, which includes the multifactor authentication trusted IPs feature. Continuous access evaluation has no insight into that condition.'
                    }
                    Else {
                        'Every named location this policy references is a country or region location. Continuous access evaluation has no insight into country and region conditions.'
                    })

                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($entry.Name)"
                        Prop  = [PSCustomObject]@{
                            'PolicyState'       = "$($entry.Policy.state)"
                            'LocationTypes'     = $(If (@($entry.Types).Count -eq 0) { 'All Trusted' } Else { (@($entry.Types) -join ', ') })
                            'ReferencedLocations' = (@($entry.LocationNames) -join ', ')
                            'EnforcementGap'    = $reason
                            'Consequence'       = 'Microsoft Entra ID issues a one hour access token without the instant IP enforcement check for sign-ins matching this condition. The policy still applies at sign-in and at token refresh, so it remains a valid control, but it is not enforced in near real time when the user changes network location.'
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
                    Name  = 'Licensing - continuous access evaluation location enforcement'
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

return Inspect-CAELocationEnforcement
