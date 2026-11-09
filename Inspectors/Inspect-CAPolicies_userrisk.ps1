$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CAPolicies_userrisk {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        $disabledPolicies = 0
        $reportOnlyPolicies = 0
        $noAction = 0

        If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM_P2") {
            $results = [System.Collections.Generic.List[Object]]::new()

            $secureDefault = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy").Value)

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/conditionalAccessPolicies").Value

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
                $policies = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value | Where-Object { ($null -ne $_.conditions.userRiskLevels) -and (($_.conditions.userRiskLevels -eq 'high') -or ($_.conditions.userRiskLevels -eq 'medium')) })

                If (($policies | Measure-Object).Count -gt 0) {
                    $results = [System.Collections.Generic.List[Object]]::new()

                    Foreach ($policy in $policies) {

                        $result = [PSCustomObject]@{
                            Name  = $policy.DisplayName
                            Prop  = [PSCustomObject]@{
                                State           = $policy.State
                                GrantConditions = $policy.grantcontrols.builtincontrols
                                UserRisk        = $policy.conditions.userRiskLevels
                            }
                            State = ''
                        }

                        # Enabled Policies
                        If ((($result.UserRisk -contains 'high') -or ($result.UserRisk -contains 'medium')) -and ($result.GrantConditions -ne 'block') -and ($result.State -eq 'enabled')) {
                            $results.Add($result)
                            $noAction += 1
                        }
                        If ((($result.Prop.UserRisk -contains 'high') -or ($result.Prop.UserRisk -contains 'medium')) -and ($result.Prop.GrantConditions -notcontains 'passwordChange') -and ($result.Prop.State -eq 'enabled')) {
                            $results.Add($result)
                            $noAction += 1
                        }

                        # Disabled Policies
                        If ((($result.UserRisk -contains 'high') -or ($result.UserRisk -contains 'medium')) -and ($result.GrantConditions -eq 'block') -and ($result.State -eq 'disabled')) {
                            $results.Add($result)
                            $disabledPolicies += 1
                        }
                        If ((($result.Prop.UserRisk -contains 'high') -or ($result.Prop.UserRisk -contains 'medium')) -and ($result.Prop.GrantConditions -contains 'passwordChange') -and ($result.Prop.State -eq 'disabled')) {
                            $results.Add($result)
                            $disabledPolicies += 1
                        }

                        # Report Only Policies
                        If ((($result.UserRisk -contains 'high') -or ($result.UserRisk -contains 'medium')) -and ($result.GrantConditions -eq 'block') -and ($result.State -eq 'enabledForReportingButNotEnforced')) {
                            $results.Add($result)
                            $reportOnlyPolicies += 1
                        }
                        If ((($result.Prop.UserRisk -contains 'high') -or ($result.Prop.UserRisk -contains 'medium')) -and ($result.Prop.GrantConditions -contains 'passwordChange') -and ($result.Prop.State -eq 'enabledForReportingButNotEnforced')) {
                            $results.Add($result)
                            $reportOnlyPolicies += 1
                        }
                    }

                }`
                    Else {
                    # Dead code in the original: this is the Else of "If ($policies count > 0)", so it
                    # fires only when no user-risk policies exist. In that case $results stays the empty
                    # list and AffectedObjects is overwritten with it below, so the finding never
                    # surfaces. The original Description/RiskRating assignments are removed; behavior
                    # (returns $null) is unchanged. See migration report.
                }
            }
        }
        Else {
            # Dead code in the original: the not-licensed branch set AffectedObjects, Description, and
            # RiskRating, but $results is only initialized inside the licensed block, so the
            # "$finding.AffectedObjects = $results" line below overwrites AffectedObjects with $null and
            # the finding never surfaces. Assignments removed; behavior (returns $null) is unchanged.
            # See migration report.
        }

        $finding.AffectedObjects = $results

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
Return $null
    }
}

return Inspect-CAPolicies_userrisk
