$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAPolicies_deviceCompliance {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)
        $disabledPolicies = 0
        $reportOnlyPolicies = 0
        $noAction = 0

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - No Conditional Access Policies Require Device Compliance'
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
                $policies = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value)

                $totalCount = ($policies | Measure-Object).Count

                If (($policies | Measure-Object).Count -gt 0) {
                    $results = [System.Collections.Generic.List[Object]]::new()

                    Foreach ($policy in $policies) {

                        $result = [PSCustomObject]@{
                            Name  = $policy.DisplayName
                            Prop  = [PSCustomObject]@{
                                State               = $policy.State
                                GrantConditions     = $policy.grantcontrols.builtincontrols
                                DeviceConfiguration = $policy.conditions.devices
                            }
                            State = ''
                        }

                        # A policy enforces device compliance when it requires a compliant device,
                        # or blocks access with a device filter excluding compliant devices.
                        $isComplianceRelevant = (($result.Prop.GrantConditions -contains 'compliantDevice') -or (($result.Prop.GrantConditions -contains 'block') -and ($result.Prop.DeviceConfiguration.deviceFilter.rule -eq 'device.isCompliant -eq True') -and ($result.Prop.DeviceConfiguration.deviceFilter.mode -eq 'exclude')))

                        If (-not $isComplianceRelevant) {
                            $noAction += 1
                        }
                        ElseIf ($result.Prop.State -eq 'disabled') {
                            $results.Add($result)
                            $disabledPolicies += 1
                        }
                        ElseIf ($result.Prop.State -eq 'enabledForReportingButNotEnforced') {
                            $results.Add($result)
                            $reportOnlyPolicies += 1
                        }
                    }

                    If (($noAction -eq $totalCount) -and (! $reportOnlyPolicies -and ! $disabledPolicies)) {
                        $results.Add([PSCustomObject]@{
                                Name  = "No Conditional Access policy requires device compliance"
                                Prop  = [PSCustomObject]@{
                                    'Conditional Access Policies Count' = $totalCount
                                }
                                State = ''
                            })
                    }
                }
            }
        }

        $finding.AffectedObjects = $results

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

return Inspect-CAPolicies_deviceCompliance
