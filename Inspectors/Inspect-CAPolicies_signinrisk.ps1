$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAPolicies_signinrisk {
    Try {
        # SOTERIA-VERIFIED 2026-10-19: Microsoft Entra ID Protection requires Entra ID P2.
        # "Using this feature requires Microsoft Entra ID P2 licenses", and the capability table
        # lists Risk policies, "Users at risk detected alerts", "Weekly digest", and "Microsoft
        # Graph | All risk reports" as No for Free and No for P1, Yes only for P2 / Entra Suite.
        #   https://learn.microsoft.com/en-us/entra/id-protection/overview-identity-protection
        # Routed through the shared resolver rather than comparing one service plan with -eq, so the
        # satisfying set stays in one place and the catalog is read once per run.
        # The previous condition matched AAD_PREMIUM, so a P1-only tenant was evaluated against
        # risk-based Conditional Access, which the table above shows it cannot configure at all.
        # It now gates on the requirement this inspector already declared in its corpus entry.
        $tenantLicensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2' -Catalog @(Get-TenantLicenseCatalogCached)

        $disabledPolicies = 0
        $reportOnlyPolicies = 0
        $noAction = 0

        If ($tenantLicensed) {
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
                $policies = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value | Where-Object { ($null -ne $_.conditions.signinRiskLevels) -and (($_.conditions.signinRiskLevels -eq 'high') -or ($_.conditions.signinRiskLevels -eq 'medium')) })

                $totalCount = ($policies | Measure-Object).Count

                If ($totalCount -gt 0) {
                    $results = [System.Collections.Generic.List[Object]]::new()

                    Foreach ($policy in $policies) {

                        $result = [PSCustomObject]@{
                            Name  = $policy.DisplayName
                            Prop  = [PSCustomObject]@{
                                State           = $policy.State
                                GrantConditions = $policy.grantcontrols.builtincontrols
                                SigninRisk      = $policy.conditions.signInRiskLevels
                            }
                            State = ''
                        }

                        # Enabled policies that take no blocking action on risky sign-ins
                        If (($result.Prop.SigninRisk -eq 'high') -and ($result.Prop.GrantConditions -ne 'block') -and ($result.Prop.State -eq 'enabled')) {
                            $results.Add($result)
                            $noAction += 1
                        }
                        If (($result.Prop.SigninRisk -eq 'medium') -and ($result.Prop.GrantConditions -ne 'block') -and ($result.Prop.State -eq 'enabled')) {
                            $results.Add($result)
                            $noAction += 1
                        }

                        # Disabled Policies
                        If (($result.Prop.SigninRisk -eq 'high') -and ($result.Prop.State -eq 'disabled')) {
                            $results.Add($result)
                            $disabledPolicies += 1
                        }
                        If (($result.Prop.SigninRisk -eq 'medium') -and ($result.Prop.State -eq 'disabled')) {
                            $results.Add($result)
                            $disabledPolicies += 1
                        }

                        # Report Only Policies
                        If (($result.Prop.SigninRisk -eq 'high') -and ($result.Prop.State -eq 'enabledForReportingButNotEnforced')) {
                            $results.Add($result)
                            $reportOnlyPolicies += 1
                        }
                        If (($result.Prop.SigninRisk -eq 'medium') -and ($result.Prop.State -eq 'enabledForReportingButNotEnforced')) {
                            $results.Add($result)
                            $reportOnlyPolicies += 1
                        }
                    }

                }
                Else {
                    # No Conditional Access policy targets sign-in risk at all.
                    $results.Add([PSCustomObject]@{
                            Name  = "No Conditional Access policies target sign-in risk"
                            Prop  = [PSCustomObject]@{
                                'Sign-in Risk Policies Count' = $totalCount
                            }
                            State = ''
                        })
                }
            }
        }
        Else {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - No Conditional Access Policies Block Risky Sign-in'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P2'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P2 to enable risk-based Conditional Access.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P2'
            Return $finding
        }

        $finding.AffectedObjects = $results

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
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

return Inspect-CAPolicies_signinrisk
