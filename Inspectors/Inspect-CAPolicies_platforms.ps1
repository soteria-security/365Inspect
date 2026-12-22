$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAPolicies_platforms {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)
        $disabledPolicies = 0
        $reportOnlyPolicies = 0
        $incompletePolicies = 0

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Conditional Access Policies - Device Platforms'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable Conditional Access.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        If ($licensed) {
            $results = [System.Collections.Generic.List[Object]]::new()

            $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value

            If ($secureDefault.IsEnabled -eq $true) {
                $secDef = [PSCustomObject]@{
                    Name = "Secure Defaults Enabled. Conditonal Access Not Supported."
                    Prop = [PSCustomObject]@{
                        'Secure Defaults Enabled' = $secureDefault.IsEnabled
                    }
                }

                $results.Add($secDef)

            }
            ElseIf (($secureDefault.IsEnabled -eq $false) -and (($conditionalAccess | Measure-Object).count -eq 0)) {
                $secDef = [PSCustomObject]@{
                    Name = "No Conditional Access Policies Exist"
                    Prop = [PSCustomObject]@{
                        'Secure Defaults Enabled'           = $secureDefault.IsEnabled
                        'Conditional Access Policies Count' = ($conditionalAccess | Measure-Object).count
                    }
                }

                $results.Add($secDef)

            }
            else {
                Foreach ($policy in $conditionalAccess) {

                    $platforms = @("android", "iOS", "windows", "windowsPhone", "macOS", "linux")

                    If (($null -ne $policy.conditions.platforms) -and ((($policy.conditions.platforms.includePlatforms).Count -ge 1) -or (($policy.conditions.platforms.excludePlatforms).count -ge 1))) {
                        $result = [PSCustomObject]@{
                            Name  = $policy.displayName
                            Prop  = @{
                                State             = $policy.State
                                IncludedPlatforms = $policy.conditions.platforms.includeplatforms
                                ExcludedPlatforms = $policy.conditions.platforms.excludeplatforms
                                GrantConditions   = $policy.grantcontrols.builtincontrols
                                Finding           = ''
                            }
                            State = ''
                        }

                        If ((($result.Prop.IncludedPlatforms -ne 'all') -and ((($result.Prop.IncludedPlatforms).count + ($result.Prop.ExcludedPlatforms).count) -lt ($platforms).Count)) -and ($result.Prop.State -eq 'enabled')) {
                            foreach ($platform in $platforms) {
                                If ($result.Prop.IncludedPlatforms -notcontains $platform) {
                                    $result.Prop.Finding += "$platform devices not included in this policy. "
                                }
                                If ($result.Prop.ExcludedPlatforms -contains $platform) {
                                    $result.Prop.Finding += "$platform devices are explicitly excluded from this policy. "
                                }
                            }

                            $incompletePolicies += 1
                        }
                        ElseIf ((($result.Prop.IncludedPlatforms -eq 'all') -or ((($result.Prop.IncludedPlatforms).count + ($result.Prop.ExcludedPlatforms).count) -eq ($platforms).Count)) -and ($result.Prop.State -eq 'enabledForReportingButNotEnforced')) {
                            $reportOnlyPolicies += 1
                        }
                        ElseIf ((($result.Prop.IncludedPlatforms -eq 'all') -or ((($result.Prop.IncludedPlatforms).count + ($result.Prop.ExcludedPlatforms).count) -eq ($platforms).Count)) -and ($result.Prop.State -eq 'disabled')) {
                            $disabledPolicies += 1
                        }

                        If ([string]::IsNullOrWhiteSpace($result.Prop.Finding)) {
                            $result.Prop.Finding = 'None'
                        }

                        $results.Add($result)
                    }
                }

                $finding.AffectedObjects = $results
            }
        }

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

return Inspect-CAPolicies_platforms
