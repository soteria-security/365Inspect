$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Get-NlhNamedLocation {
    $locations = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/beta/identity/conditionalAccess/namedLocations"

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri
        Foreach ($item in @($page.Value)) { $locations.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @(@($locations) | Where-Object { "$($_.'@odata.type')" -notmatch 'compliantNetworkNamedLocation' })
}

Function Get-NlhPolicyList {
    $policies = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies"

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri
        Foreach ($item in @($page.Value)) { $policies.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @($policies)
}

Function Get-NlhCidrPrefix {
    Param([string] $Cidr)

    $parts = @("$Cidr".Trim() -split '/')
    If ($parts.Count -lt 2) { Return $null }
    $prefix = 0
    If ([int]::TryParse($parts[1], [ref] $prefix)) { Return $prefix }
    Return $null
}

Function Get-NlhNonPublicRange {
    Param([string] $Cidr)

    $address = ("$Cidr".Trim() -split '/')[0]
    If ([string]::IsNullOrWhiteSpace($address)) { Return $null }

    If ($address -match ':') {
        $v6 = $address.ToLower()
        If ($v6 -match '^f[cd]') { Return 'IPv6 unique local address space (RFC 4193)' }
        If ($v6 -match '^fe[89ab]') { Return 'IPv6 link local address space' }
        Return $null
    }

    $octets = @($address -split '\.')
    If ($octets.Count -ne 4) { Return $null }
    $first = 0
    $second = 0
    If (-not [int]::TryParse($octets[0], [ref] $first)) { Return $null }
    If (-not [int]::TryParse($octets[1], [ref] $second)) { Return $null }

    If ($first -eq 10) { Return 'RFC 1918 private address space (10.0.0.0/8)' }
    If ($first -eq 172 -and $second -ge 16 -and $second -le 31) { Return 'RFC 1918 private address space (172.16.0.0/12)' }
    If ($first -eq 192 -and $second -eq 168) { Return 'RFC 1918 private address space (192.168.0.0/16)' }
    If ($first -eq 127) { Return 'Loopback address space (127.0.0.0/8)' }
    If ($first -eq 169 -and $second -eq 254) { Return 'Link local address space (169.254.0.0/16)' }
    If ($first -eq 100 -and $second -ge 64 -and $second -le 127) { Return 'Carrier grade NAT address space (RFC 6598)' }
    Return $null
}

Function Inspect-NamedLocationHygiene {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - named location hygiene'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Named locations are consumed by the Conditional Access network condition, which requires Microsoft Entra ID P1 or higher. Acquire the licence, then re-run this inspector.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        $broadIpv4Prefix = 16
        $broadIpv6Prefix = 48

        $locations = @(Get-NlhNamedLocation)
        If ($locations.Count -eq 0) { Return $null }

        $policies = @(Get-NlhPolicyList)
        $referencedIds = [System.Collections.Generic.List[String]]::new()
        Foreach ($policy in $policies) {
            Foreach ($id in @(@($policy.conditions.locations.includeLocations) + @($policy.conditions.locations.excludeLocations))) {
                If (-not [string]::IsNullOrWhiteSpace("$id")) { $referencedIds.Add("$id") }
            }
        }

        $broadTrusted = [System.Collections.Generic.List[Object]]::new()
        $nonPublic = [System.Collections.Generic.List[Object]]::new()
        $unreferenced = [System.Collections.Generic.List[Object]]::new()

        Foreach ($location in $locations) {
            $locationId = "$($location.id)"
            $isTrusted = ($location.isTrusted -eq $true)
            $ranges = @(@($location.ipRanges) | ForEach-Object { "$($_.cidrAddress)" } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

            $broadRanges = @()
            $nonPublicRanges = @()
            Foreach ($range in $ranges) {
                $prefix = Get-NlhCidrPrefix -Cidr $range
                $limit = If ($range -match ':') { $broadIpv6Prefix } Else { $broadIpv4Prefix }
                If (($null -ne $prefix) -and ($prefix -lt $limit)) { $broadRanges += $range }

                $class = Get-NlhNonPublicRange -Cidr $range
                If (-not [string]::IsNullOrWhiteSpace("$class")) { $nonPublicRanges += "$range ($class)" }
            }

            $summary = [PSCustomObject]@{
                Location        = $location
                Id              = $locationId
                DisplayName     = "$($location.displayName)"
                Type            = "$($location.'@odata.type')" -replace '^#microsoft\.graph\.', ''
                IsTrusted       = $isTrusted
                Ranges          = $ranges
                BroadRanges     = $broadRanges
                NonPublicRanges = $nonPublicRanges
            }

            If ($isTrusted -and $broadRanges.Count -gt 0) { $broadTrusted.Add($summary) }
            If ($nonPublicRanges.Count -gt 0) { $nonPublic.Add($summary) }
            If (-not ($referencedIds -contains $locationId)) { $unreferenced.Add($summary) }
        }

        If ($broadTrusted.Count -gt 0) {
            Foreach ($entry in $broadTrusted) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($entry.DisplayName)"
                        Prop  = [PSCustomObject]@{
                            'LocationType'     = "$($entry.Type)"
                            'MarkedTrusted'    = $entry.IsTrusted
                            'BroadRanges'      = (@($entry.BroadRanges) -join ', ')
                            'Threshold'        = "Soteria flags a trusted range broader than /$broadIpv4Prefix for IPv4 or /$broadIpv6Prefix for IPv6. Microsoft permits any mask greater than /8."
                            'TotalRangeCount'  = @($entry.Ranges).Count
                            'NonPublicRanges'  = $(If (@($entry.NonPublicRanges).Count -eq 0) { 'None' } Else { (@($entry.NonPublicRanges) -join '; ') })
                            'Consequence'      = 'Sign-ins from anywhere in this range are treated as trusted, which raises the confidence of Microsoft Entra ID Protection risk calculation across the whole range and satisfies any policy that includes or excludes trusted locations.'
                        }
                        State = ''
                    })
            }
            Return $finding
        }

        If ($nonPublic.Count -gt 0) {
            Foreach ($entry in $nonPublic) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($entry.DisplayName)"
                        Prop  = [PSCustomObject]@{
                            'LocationType'    = "$($entry.Type)"
                            'MarkedTrusted'   = $entry.IsTrusted
                            'NonPublicRanges' = (@($entry.NonPublicRanges) -join '; ')
                            'TotalRangeCount' = @($entry.Ranges).Count
                            'Consequence'     = 'Microsoft Entra ID evaluates the public address a network uses to reach the internet, never the internal address of the device. A non-public range inside a named location can never match a sign-in, so it contributes nothing and overstates the coverage the location appears to provide.'
                        }
                        State = ''
                    })
            }
            Return $finding
        }

        If ($unreferenced.Count -gt 0) {
            Foreach ($entry in $unreferenced) {
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = "$($entry.DisplayName)"
                        Prop  = [PSCustomObject]@{
                            'LocationType'     = "$($entry.Type)"
                            'MarkedTrusted'    = $entry.IsTrusted
                            'RangeCount'       = @($entry.Ranges).Count
                            'PolicyReferences' = 'None. No Conditional Access policy includes or excludes this location.'
                            'ResidualEffect'   = $(If ($entry.IsTrusted) {
                                    'This location is marked trusted, so it continues to influence Microsoft Entra ID Protection risk calculation even though no policy references it.'
                                }
                                Else {
                                    'This location is not marked trusted and no policy references it, so it currently has no effect.'
                                })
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
                    Name  = 'Licensing - named location hygiene'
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

return Inspect-NamedLocationHygiene
