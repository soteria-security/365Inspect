$ErrorActionPreference = "Stop"

Function Inspect-CAPolicies_DeviceCodeFlow {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*") {

            $secureDefault = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy").Value)

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/conditionalAccessPolicies").Value

            If ($secureDefault.IsEnabled -eq $true) {

            }
            ElseIf (($secureDefault.IsEnabled -eq $false) -and ($conditionalAccess.count -eq 0)) {
                $finding.AffectedObjects = "No Conditional Access Policies found, and Secure Defaults is disabled"
            }
            else {
                $totalCount = ($conditionalAccess | Measure-Object).Count
                $noAction = 0
                $alternatePolicies = [System.Collections.Generic.List[Object]]::new()
                $disabledPolicies = [System.Collections.Generic.List[Object]]::new()

                Foreach ($policy in $conditionalAccess) {
                    $actions = $policy.conditions.authenticationFlows.transferMethods
                    If ($actions -notmatch 'deviceCodeFlow') {
                        $noAction += 1
                    }
                    Elseif (($actions -match 'deviceCodeFlow') -and ($policy.State -ne 'enabled')) {
                        $disabledPolicies.Add("$($policy.DisplayName) is not enabled.")
                    }
                    ElseIf (($actions -match 'deviceCodeFlow') -and ($policy.grantControls.builtInControls -ne 'block' -or ([string]::IsNullOrEmpty($policy.grantControls.builtincontrols) -or ($policy.grantControls.authenticationStrength.requirementsSatisfied -eq 'mfa')))) {
                        $alternatePolicies.Add("$($policy.displayName) is configured, but does not block Device Code Authentication flows.")
                    }
                }

                If ($noAction -eq $totalCount) {
                    $finding.AffectedObjects = "No policies block the Device Code Authentication flow."
                }
                If ($disabledPolicies -and (! $alternatePolicies)) {
                    $finding.AffectedObjects = $disabledPolicies
                }
                ElseIf ($disabledPolicies -and $alternatePolicies) {
                    $combined = @($disabledPolicies, $alternatePolicies)

                    $finding.AffectedObjects = $combined
                }
                ElseIf ($alternatePolicies -and (! $disabledPolicies)) {
                    $finding.AffectedObjects = $alternatePolicies
                }
            }

            If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
                Return $finding
            }
        }
    }
    Catch {
        Return $_.Exception.Message
    }
}

Return Inspect-CAPolicies_DeviceCodeFlow
