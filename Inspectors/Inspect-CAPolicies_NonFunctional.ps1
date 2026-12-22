$ErrorActionPreference = "Stop"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAPolicies_NonFunctional {
    Try {
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Conditional Access Policies Do Not Apply'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable Conditional Access.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")

        If ($secureDefault.IsEnabled -eq $true) {
            Return $null
        }

        $policies = [System.Collections.Generic.List[Object]]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies")
        If ($null -ne $query.Value) { $policies.AddRange($query.Value) }

        While ($null -ne $query.'@odata.nextLink') {
            $query = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextLink')")
            If ($null -ne $query.Value) { $policies.AddRange($query.Value) }
        }

        $enforcingInert = [System.Collections.Generic.List[Object]]::new()
        $reportOnlyInert = [System.Collections.Generic.List[Object]]::new()

        ForEach ($policy in $policies) {
            # SOTERIA-VERIFIED: state is a conditionalAccessPolicyState whose documented values are
            # enabled, disabled, and enabledForReportingButNotEnforced. Only enabled enforces. Report-only
            # is carried here rather than skipped because a policy targeting nothing matches no sign-in and
            # so produces no report-only results either, which means the policy impact review an
            # administrator reads before enabling it returns an empty, misleadingly clean answer.
            If (($policy.state -ne 'enabled') -and ($policy.state -ne 'enabledForReportingButNotEnforced')) { Continue }

            # SOTERIA-VERIFIED: a policy that targets no resource returns includeApplications as a
            # single-element collection holding the literal string None. Observed 2026-11-20 in a live
            # beta/identity/conditionalAccess/policies response, on two enabled policies in a production
            # tenant. None is NOT in the documented value set for the property, which is a list of client
            # IDs (appId) or one of All, Office365, and MicrosoftAdminPortals, on either the v1.0 or the
            # beta conditionalAccessApplications page, and Microsoft does not document what the property
            # holds in this state at all. A check written only against the documented values sees a
            # populated collection and skips the policy, which is the whole defect this inspector exists
            # to catch. The empty collection is filtered as well because the sentinel is what the service
            # returns today rather than a contract it has published.
            # DO NOT "correct" the None comparison against the documentation.
            $targetApps = @($policy.conditions.applications.includeApplications | Where-Object { $_ -and ("$_" -ne 'None') })

            # SOTERIA-VERIFIED: the applications condition targets one of three alternatives chosen from
            # the single 'Select what this policy applies to' menu under Assignments, Target resources:
            # resources through includeApplications, user actions through includeUserActions (documented
            # values urn:user:registersecurityinfo and urn:user:registerdevice), or authentication context
            # through includeAuthenticationContextClassReferences (documented values c1 through c25).
            # applicationFilter targets applications dynamically through custom security attributes. A
            # policy using any of the other three legitimately carries no application scope and is fully
            # functional, so counting it here would be a false positive. Privileged Identity Management
            # role activation policies land in the authentication context branch, because PIM enforces its
            # activation requirement through one. Same rationale as Inspect-CAPolicyApplicationScope.ps1.
            $targetUserActions = @($policy.conditions.applications.includeUserActions)
            $targetAuthContexts = @($policy.conditions.applications.includeAuthenticationContextClassReferences)
            $targetFilter = $null -ne $policy.conditions.applications.applicationFilter

            If (($targetApps.Count -gt 0) -or ($targetUserActions.Count -gt 0) -or ($targetAuthContexts.Count -gt 0) -or $targetFilter) { Continue }

            $controls = @($policy.grantControls.builtInControls)
            If ($null -ne $policy.grantControls.authenticationStrength) {
                $controls += "authenticationStrength: $($policy.grantControls.authenticationStrength.displayName)"
            }

            $row = [PSCustomObject]@{
                Name  = "$($policy.displayName)"
                Prop  = [PSCustomObject]@{
                    'Policy ID'      = "$($policy.id)"
                    'State'          = "$($policy.state)"
                    'Enforcement'    = If ($policy.state -eq 'enabled') { 'Enforcing, but matches no sign-in' } Else { 'Report-only, and would match no sign-in if enabled' }
                    'Target'         = 'No resource, user action, or authentication context'
                    'Grant Controls' = If ($controls.Count -gt 0) { ($controls -join ', ') } Else { 'None' }
                    'Last Modified'  = If ($policy.modifiedDateTime) { "$($policy.modifiedDateTime)" } Else { "$($policy.createdDateTime)" }
                }
                State = ''
            }

            If ($policy.state -eq 'enabled') { $enforcingInert.Add($row) | Out-Null }
            Else { $reportOnlyInert.Add($row) | Out-Null }
        }

        If ($enforcingInert.Count -gt 0) {
            ForEach ($row in $enforcingInert) { $finding.AffectedObjects.Add($row) | Out-Null }
            ForEach ($row in $reportOnlyInert) { $finding.AffectedObjects.Add($row) | Out-Null }
            Return $finding
        }

        If ($reportOnlyInert.Count -gt 0) {
            ForEach ($row in $reportOnlyInert) { $finding.AffectedObjects.Add($row) | Out-Null }
            Return $null
        }

        Return $null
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

Return Inspect-CAPolicies_NonFunctional
