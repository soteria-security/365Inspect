$ErrorActionPreference = "Stop"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CAPolicyApplicationScope {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If (-not ($tenantLicense.ServicePlanName -match "AAD_PREMIUM")) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Conditional Access Protection Does Not Reach Every Application and Every User'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable Conditional Access.'
                    }
                    State = ''
                })
            Return $finding
        }

        # Built-in grant controls that make a policy protective for the purposes of this check.
        # SOTERIA-VERIFIED: builtInControls is a conditionalAccessGrantControl collection whose
        # documented values are block, mfa, compliantDevice, domainJoinedDevice, approvedApplication,
        # compliantApplication, passwordChange, unknownFutureValue, and riskRemediation. The casing
        # below is the documented casing; domainJoinedDevice is the hybrid Entra joined requirement.
        $protectiveControls = @('mfa', 'compliantDevice', 'domainJoinedDevice')

        $caPolicies = [System.Collections.Generic.List[Object]]::new()
        $caQuery = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies"
        If ($null -ne $caQuery.Value) { $caPolicies.AddRange($caQuery.Value) }
        While ($null -ne $caQuery.'@odata.nextLink') {
            $caQuery = Invoke-GraphRequest -Method GET -Uri $caQuery.'@odata.nextLink'
            If ($null -ne $caQuery.Value) { $caPolicies.AddRange($caQuery.Value) }
        }

        $protectivePolicyCount = 0
        $userActionScopedCount = 0
        $nonQualifying = [System.Collections.Generic.List[Object]]::new()
        $baselines = [System.Collections.Generic.List[Object]]::new()

        Foreach ($policy in $caPolicies) {
            # SOTERIA-VERIFIED: state is a conditionalAccessPolicyState whose documented values are
            # enabled, disabled, and enabledForReportingButNotEnforced. Only enabled policies enforce.
            If ($policy.state -ne 'enabled') { Continue }

            # SOTERIA-VERIFIED: the applications condition targets one of three alternatives, chosen
            # from the single 'Select what this policy applies to' menu under Assignments, Target
            # resources: resources through includeApplications, user actions through includeUserActions
            # (documented values urn:user:registersecurityinfo and urn:user:registerdevice), or
            # authentication context through includeAuthenticationContextClassReferences (documented
            # values c1 through c25). A policy scoped to a user action or an authentication context has
            # no application scope to widen, because it fires on a directory operation or on a resource
            # that requested a step-up rather than on a token request naming an application, and the
            # All sentinel is not available to it. Counting such a policy here would produce a false
            # positive. Privileged Identity Management role activation policies land in this branch,
            # because PIM enforces its activation requirement through an authentication context.
            If (($policy.conditions.applications.includeUserActions | Measure-Object).Count -gt 0 -or
                ($policy.conditions.applications.includeAuthenticationContextClassReferences | Measure-Object).Count -gt 0) {
                $userActionScopedCount++
                Continue
            }

            $builtInControls = @($policy.grantControls.builtInControls)
            $enforcedControls = @($builtInControls | Where-Object { $protectiveControls -contains $_ })

            # SOTERIA-VERIFIED: authenticationStrength is a relationship on conditionalAccessGrantControls
            # of type authenticationStrengthPolicy, not a builtInControls member, and it is returned
            # inline by GET /identity/conditionalAccess/policies without $expand (it is present and
            # null on policies that do not use it). A non-null value is therefore the correct test.
            $hasAuthStrength = $null -ne $policy.grantControls.authenticationStrength

            If (($enforcedControls | Measure-Object).Count -eq 0 -and -not $hasAuthStrength) { Continue }

            $protectivePolicyCount++

            $reportedControls = [System.Collections.Generic.List[string]]::new()
            If (($enforcedControls | Measure-Object).Count -gt 0) { $reportedControls.AddRange([string[]]$enforcedControls) }
            If ($hasAuthStrength) { $reportedControls.Add("authenticationStrength: $($policy.grantControls.authenticationStrength.displayName)") }

            # SOTERIA-VERIFIED: includeApplications is a String collection that is either a list of
            # client IDs (appId) or one of All, Office365, and MicrosoftAdminPortals. Only All covers
            # every application; Office365 and MicrosoftAdminPortals expand to fixed Microsoft-published
            # sets. applicationFilter targets applications dynamically through custom security
            # attributes, which is also a subset rather than every application.
            $includedApplications = @($policy.conditions.applications.includeApplications)
            $excludedApplications = @($policy.conditions.applications.excludeApplications)
            $hasApplicationFilter = $null -ne $policy.conditions.applications.applicationFilter

            # SOTERIA-VERIFIED: includeUsers is documented as user IDs in scope of policy unless
            # explicitly excluded, None, All, or GuestsOrExternalUsers. Only All reaches every user.
            # A workload identity policy populates conditions.clientApplications instead of
            # conditions.users, so it fails this test and is correctly not treated as a user baseline.
            $includedUsers = @($policy.conditions.users.includeUsers)

            # SOTERIA-VERIFIED: clientAppTypes is a required conditionalAccessClientApp collection whose
            # documented values are all, browser, mobileAppsAndDesktopClients, exchangeActiveSync,
            # easSupported, and other.
            # NOT VERIFIED: Microsoft does not document which of these values a Resource Owner Password
            # Credentials token request is classified as. Requiring the all value removes the need to
            # know, because all covers every client application type by definition. A baseline narrowed
            # to any subset leaves that classification an open question, so it does not qualify here.
            $clientAppTypes = @($policy.conditions.clientAppTypes)

            $excludedPrincipalCount = ($policy.conditions.users.excludeUsers | Measure-Object).Count +
                ($policy.conditions.users.excludeGroups | Measure-Object).Count +
                ($policy.conditions.users.excludeRoles | Measure-Object).Count
            $excludesGuests = $null -ne $policy.conditions.users.excludeGuestsOrExternalUsers

            $coversAllApplications = $includedApplications -contains 'All'
            $coversAllUsers = $includedUsers -contains 'All'
            $coversAllClientTypes = $clientAppTypes -contains 'all'

            # A qualifying tenant-wide baseline covers every application with no application exclusion,
            # every user, and every client application type. A policy meeting that bar is evaluated for
            # a token request naming any application identifier, including a fabricated or unregistered
            # one, so its presence closes the gap that a narrowly scoped policy would otherwise leave
            # open. Any narrowly scoped policy sitting alongside it is a deliberate addition on top of
            # the baseline rather than evidence of missing coverage.
            If ($coversAllApplications -and $coversAllUsers -and $coversAllClientTypes -and ($excludedApplications | Measure-Object).Count -eq 0) {
                $baselines.Add([PSCustomObject]@{
                        Name  = $policy.displayName
                        Prop  = [PSCustomObject]@{
                            'Policy State'                      = $policy.state
                            'Enforced Grant Controls'           = ($reportedControls -join ', ')
                            'Grant Control Operator'            = If ([string]::IsNullOrWhiteSpace($policy.grantControls.operator)) { 'Not set' } Else { $policy.grantControls.operator }
                            'Targeted Client App Types'         = ($clientAppTypes -join ', ')
                            'Excluded Principal Count'          = $excludedPrincipalCount
                            'Excluded Users'                    = If (($policy.conditions.users.excludeUsers | Measure-Object).Count -gt 0) { (@($policy.conditions.users.excludeUsers) -join ', ') } Else { 'None' }
                            'Excluded Groups'                   = If (($policy.conditions.users.excludeGroups | Measure-Object).Count -gt 0) { (@($policy.conditions.users.excludeGroups) -join ', ') } Else { 'None' }
                            'Excluded Roles'                    = If (($policy.conditions.users.excludeRoles | Measure-Object).Count -gt 0) { (@($policy.conditions.users.excludeRoles) -join ', ') } Else { 'None' }
                            'Excludes Guests or External Users' = $excludesGuests
                        }
                        State = ''
                    })
                Continue
            }

            # Record precisely which requirement the policy fails, so a policy that covers all
            # applications but only for one group is not reported as though it named an application list.
            $shortfalls = [System.Collections.Generic.List[string]]::new()
            If (-not $coversAllApplications) {
                If ($hasApplicationFilter) { $shortfalls.Add('targets applications through a custom security attribute filter rather than All resources') }
                Else { $shortfalls.Add('targets a named application list rather than All resources') }
            }
            ElseIf (($excludedApplications | Measure-Object).Count -gt 0) {
                $shortfalls.Add('targets All resources but carries application exclusions')
            }
            If (-not $coversAllUsers) { $shortfalls.Add('does not target All users') }
            If (-not $coversAllClientTypes) { $shortfalls.Add('limits the client app types condition to a subset') }

            $nonQualifying.Add([PSCustomObject]@{
                    Name  = $policy.displayName
                    Prop  = [PSCustomObject]@{
                        'Policy State'                    = $policy.state
                        'Why It Is Not a Tenant Baseline' = ($shortfalls -join '; ')
                        'Included Application Count'      = ($includedApplications | Measure-Object).Count
                        'Included Applications'           = If (($includedApplications | Measure-Object).Count -gt 0) { ($includedApplications -join ', ') } ElseIf ($hasApplicationFilter) { 'Custom security attribute filter' } Else { 'None specified' }
                        'Excluded Applications'           = If (($excludedApplications | Measure-Object).Count -gt 0) { ($excludedApplications -join ', ') } Else { 'None' }
                        'Included Users'                  = If (($includedUsers | Measure-Object).Count -gt 0) { ($includedUsers -join ', ') } Else { 'None specified' }
                        'Excluded Principal Count'        = $excludedPrincipalCount
                        'Enforced Grant Controls'         = ($reportedControls -join ', ')
                        'Grant Control Operator'          = If ([string]::IsNullOrWhiteSpace($policy.grantControls.operator)) { 'Not set' } Else { $policy.grantControls.operator }
                        'Targeted Client App Types'       = If (($clientAppTypes | Measure-Object).Count -gt 0) { ($clientAppTypes -join ', ') } Else { 'Not set' }
                    }
                    State = ''
                })
        }

        # Nothing to evaluate: policies were enumerated but none in the enabled state applies a
        # protective grant control to application access, so there is no application scope to assess.
        If ($protectivePolicyCount -eq 0) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'No Enabled Conditional Access Policy Applies a Protective Grant Control to Application Access'
                    Prop  = [PSCustomObject]@{
                        'Policies Enumerated'                                = $caPolicies.Count
                        'Enabled Policies Protecting Application Access'     = 0
                        'Enabled Policies Scoped to a User Action or Context' = $userActionScopedCount
                        'Protective Controls Searched For'                   = 'mfa, compliantDevice, domainJoinedDevice, authenticationStrength'
                        'Recommendation'                                     = 'Create and enable a policy requiring multifactor authentication for all users across all resources.'
                    }
                    State = ''
                })
            Return $finding
        }

        # At least one qualifying baseline reaches every principal, so the gap is closed and no finding
        # is warranted regardless of how many narrowly scoped policies sit alongside it.
        $unrestrictedBaselines = @($baselines | Where-Object { $_.Prop.'Excluded Principal Count' -eq 0 -and -not $_.Prop.'Excludes Guests or External Users' })
        If (($unrestrictedBaselines | Measure-Object).Count -gt 0) { Return $null }

        # A baseline covering all applications exists, but every one of them carves principals out of
        # scope. The excluded principals are the accounts for which the gap remains open. This branch
        # does not attempt to work out whether several baselines with different exclusion lists jointly
        # cover the directory; it reports the exclusions so that a reviewer can confirm each one.
        If ($baselines.Count -gt 0) {
            $finding.AffectedObjects = $baselines
            Return $finding
        }

        $nonQualifying.Add([PSCustomObject]@{
                Name  = 'Evaluation Summary'
                Prop  = [PSCustomObject]@{
                    'Policies Enumerated'                                = $caPolicies.Count
                    'Enabled Policies Protecting Application Access'      = $protectivePolicyCount
                    'Qualifying Tenant-Wide Baselines Found'             = 0
                    'Enabled Policies Scoped to a User Action or Context' = $userActionScopedCount
                    'Qualifying Baseline Requirements'                   = 'All resources with no application exclusions, All users, and the all client app types value.'
                }
                State = ''
            })

        $finding.AffectedObjects = $nonQualifying

        Return $finding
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

Return Inspect-CAPolicyApplicationScope
