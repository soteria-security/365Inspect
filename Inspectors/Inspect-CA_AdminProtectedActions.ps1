$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CA_AdminProtectedActions {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*") {
            $authContext = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/authenticationContextClassReferences").value

            $adminActions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions?`$filter=isAuthenticationContextSettable eq true&`$select=id,name,description,actionVerb,isEnabledForCustomRole,isAuthenticationContextSettable,authenticationContextId").value | Where-Object { ! [string]::ISNULLOREMPTY($_.authenticationContextId) }

            $permissions = @('microsoft.directory/conditionalAccessPolicies/basic/update', 'microsoft.directory/conditionalAccessPolicies/create', 'microsoft.directory/conditionalAccessPolicies/delete', 'microsoft.directory/crossTenantAccessPolicy/allowedCloudEndpoints/update', 'microsoft.directory/crossTenantAccessPolicy/default/b2bDirectConnect/update', 'microsoft.directory/crossTenantAccessPolicy/default/crossCloudMeetings/update', 'microsoft.directory/crossTenantAccessPolicy/partners/b2bCollaboration/update', 'microsoft.directory/crossTenantAccessPolicy/partners/b2bDirectConnect/update', 'microsoft.directory/crossTenantAccessPolicy/partners/create', 'microsoft.directory/crossTenantAccessPolicy/partners/crossCloudMeetings/update', 'microsoft.directory/crossTenantAccessPolicy/partners/delete', 'microsoft.directory/namedLocations/basic/update', 'microsoft.directory/namedLocations/create', 'microsoft.directory/namedLocations/delete', 'microsoft.directory/resourceNamespaces/resourceActions/authenticationContext/update', 'microsoft.directory/crossTenantAccessPolicy/default/b2bCollaboration/update', 'microsoft.directory/crossTenantAccessPolicy/default/tenantRestrictions/update', 'microsoft.directory/crossTenantAccessPolicy/partners/tenantRestrictions/update')

            $secureDefault = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy"))

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").value

            If ($secureDefault.IsEnabled -eq $true) {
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
                    }
                    Else {
                        $finding.AffectedObjects = "Protected Actions are configured, but not applied to Conditional Access Policies. Some Protected Actions may still apply."
                    }
                }
                Else {
                    $finding.AffectedObjects = "No Protected Actions configured for assignment."
                }
            }
        }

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

Return Inspect-CA_AdminProtectedActions
