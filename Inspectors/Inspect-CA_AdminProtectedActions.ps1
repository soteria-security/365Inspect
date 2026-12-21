$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CA_AdminProtectedActions {
    Try {
        $discriminator = $null
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)
        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Protected Actions Not Configured'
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
            $authContext = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/authenticationContextClassReferences").value

            $adminActions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions?`$filter=isAuthenticationContextSettable eq true&`$select=id,name,description,actionVerb,isEnabledForCustomRole,isAuthenticationContextSettable,authenticationContextId").value | Where-Object { ! [string]::ISNULLOREMPTY($_.authenticationContextId) }

            $permissions = @('microsoft.directory/conditionalAccessPolicies/basic/update', 'microsoft.directory/conditionalAccessPolicies/create', 'microsoft.directory/conditionalAccessPolicies/delete', 'microsoft.directory/crossTenantAccessPolicy/allowedCloudEndpoints/update', 'microsoft.directory/crossTenantAccessPolicy/default/b2bDirectConnect/update', 'microsoft.directory/crossTenantAccessPolicy/default/crossCloudMeetings/update', 'microsoft.directory/crossTenantAccessPolicy/partners/b2bCollaboration/update', 'microsoft.directory/crossTenantAccessPolicy/partners/b2bDirectConnect/update', 'microsoft.directory/crossTenantAccessPolicy/partners/create', 'microsoft.directory/crossTenantAccessPolicy/partners/crossCloudMeetings/update', 'microsoft.directory/crossTenantAccessPolicy/partners/delete', 'microsoft.directory/namedLocations/basic/update', 'microsoft.directory/namedLocations/create', 'microsoft.directory/namedLocations/delete', 'microsoft.directory/resourceNamespaces/resourceActions/authenticationContext/update', 'microsoft.directory/crossTenantAccessPolicy/default/b2bCollaboration/update', 'microsoft.directory/crossTenantAccessPolicy/default/tenantRestrictions/update', 'microsoft.directory/crossTenantAccessPolicy/partners/tenantRestrictions/update')

            $secureDefault = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy"))

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").value

            If ($secureDefault.IsEnabled -eq $true) {
                # Protected Actions require Conditional Access authentication contexts, which are
                # unavailable while Security Defaults is active. Report the state for review
                # rather than silently suppressing the finding.
                $finding.AffectedObjects = "Security Defaults is enabled; Conditional Access authentication contexts and Protected Actions are unavailable on this tenant."
                $discriminator = 'SecurityDefaultsActive'
            }
            ElseIf ($secureDefault.IsEnabled -eq $false) {
                If ((! [string]::IsNullOrEmpty($authContext)) -and ($null -ne $adminActions)) {

                    $caPolicies = $conditionalAccess | Where-Object { ! [string]::ISNULLOREMPTY($_.conditions.applications.includeAuthenticationContextClassReferences) }

                    If (($caPolicies.conditions.applications.includeAuthenticationContextClassReferences -contains $authContext.id) -and ($null -ne $adminActions)) {
                        $messages = [System.Collections.Generic.List[Object]]::new()
                        Foreach ($permission in $permissions) {
                            If ($adminActions.name -notcontains $permission) {
                                $messages.Add("Protected Actions missing - $permission")
                            }
                        }

                        $finding.AffectedObjects = $messages
                        $discriminator = 'ProtectedActionsMissing'
                    }
                    Else {
                        $finding.AffectedObjects = "Protected Actions are configured, but not applied to Conditional Access Policies. Some Protected Actions may still apply."
                        $discriminator = 'ProtectedActionsNotApplied'
                    }
                }
                Else {
                    $finding.AffectedObjects = "No Protected Actions configured for assignment."
                    $discriminator = 'ProtectedActionsNotConfigured'
                }
            }
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            If ($discriminator -in @('ProtectedActionsMissing', 'ProtectedActionsNotConfigured', 'SecurityDefaultsActive')) { Return $null }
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

Return Inspect-CA_AdminProtectedActions
