$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-AppManagementPolicies {
    Try {
        $defaultTenantPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/defaultAppManagementPolicy" -ErrorAction Stop)
        
        $customAppManagementPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/appManagementPolicies" -ErrorAction Stop).value

        $results = [System.Collections.Generic.List[Object]]::new()

        $discriminator = $null

        If (! $defaultTenantPolicy.isEnabled) {
            If ($customAppManagementPolicies) {
                $enabled = 0

                ForEach ($policy in $customAppManagementPolicies) {
                    If ($policy.isEnabled) {
                        $enabled ++
                    }

                    $result = [PSCustomObject]@{
                        Name                    = $policy.displayName
                        IsEnabled               = $policy.isEnabled
                        ApplicationRestrictions = @{
                            PasswordRestrictions    = @{

                            }
                            CertificateRestrictions = @{

                            }                            
                        }
                    }

                    If ($policy.restrictions.passwordCredentials) {
                        $count = 0

                        ForEach ($restriction in $policy.restrictions.passwordCredentials) {
                            $count ++
                            $setting = @{
                                $restriction.restrictionType = @{
                                    State                       = $restriction.state
                                    RestrictForAppsCreatedAfter = $restriction.restrictForAppsCreatedAfterDateTime
                                    MaxLifetime                 = $restriction.maxLifetime
                                }
                            }

                            If (! [string]::IsNullOrEmpty($restriction.excludeActors)) {
                                $setting.$($restriction.restrictionType) | Add-Member -MemberType NoteProperty -Name ExcludeActors -Value $restriction.excludeActors
                            }

                            $result.ApplicationRestrictions.PasswordRestrictions += $setting
                        }
                    }

                    If ($policy.restrictions.keyCredentials) {
                        ForEach ($restriction in $policy.restrictions.keyCredentials) {
                            $count ++
                            $setting = @{
                                $restriction.restrictionType = @{
                                    State                          = $restriction.state
                                    RestrictForAppsCreatedAfter    = $restriction.restrictForAppsCreatedAfterDateTime
                                    MaxLifetime                    = $restriction.maxLifetime
                                    CertificateAppConfigurationIds = $restriction.certificateBasedApplicationConfigurationIds -join ','
                                }
                            }

                            If (! [string]::IsNullOrEmpty($restriction.excludeActors)) {
                                $setting.$($restriction.restrictionType) | Add-Member -MemberType NoteProperty -Name ExcludeActors -Value $restriction.excludeActors
                            }

                            $result.ApplicationRestrictions.CertificateRestrictions += $setting
                        }
                    }

                    $results.Add($result)
                }

                If ($enabled -eq 0) {
                    $finding.AffectedObjects.Add("Custom Application Management policies found, but not enabled.")
                    $discriminator = 'CustomPoliciesNotEnabled'
                }
                Else {
                    $discriminator = 'CustomPoliciesEnabled'
                }
            }
            Else {
                $discriminator = 'DefaultPolicyState'

                $policy = $defaultTenantPolicy

                $result = [PSCustomObject]@{
                    Name                         = $policy.displayName
                    IsEnabled                    = $policy.isEnabled
                    ApplicationRestrictions      = @{
                        PasswordRestrictions    = @{

                        }
                        CertificateRestrictions = @{

                        }                            
                    }
                    ServicePrincipalRestrictions = @{
                        PasswordRestrictions    = @{

                        }
                        CertificateRestrictions = @{

                        }                            
                    }
                }

                If ($policy.applicationRestrictions) {
                    If ($policy.applicationRestrictions.passwordCredentials) {
                        $count = 0

                        ForEach ($restriction in $policy.applicationRestrictions.passwordCredentials) {
                            $count ++
                            $setting = @{
                                $restriction.restrictionType = @{
                                    State                       = $restriction.state
                                    RestrictForAppsCreatedAfter = $restriction.restrictForAppsCreatedAfterDateTime
                                    MaxLifetime                 = $restriction.maxLifetime
                                }
                            }

                            If (! [string]::IsNullOrEmpty($restriction.excludeActors)) {
                                $setting.$($restriction.restrictionType) | Add-Member -MemberType NoteProperty -Name ExcludeActors -Value $restriction.excludeActors
                            }

                            $result.ApplicationRestrictions.PasswordRestrictions += $setting
                        }
                    }

                    If ($policy.applicationRestrictions.keyCredentials) {
                        ForEach ($restriction in $policy.applicationRestrictions.keyCredentials) {
                            $count ++
                            $setting = @{
                                $restriction.restrictionType = @{
                                    State                          = $restriction.state
                                    RestrictForAppsCreatedAfter    = $restriction.restrictForAppsCreatedAfterDateTime
                                    MaxLifetime                    = $restriction.maxLifetime
                                    CertificateAppConfigurationIds = $restriction.certificateBasedApplicationConfigurationIds -join ','
                                }
                            }

                            If (! [string]::IsNullOrEmpty($restriction.excludeActors)) {
                                $setting.$($restriction.restrictionType) | Add-Member -MemberType NoteProperty -Name ExcludeActors -Value $restriction.excludeActors
                            }

                            $result.ApplicationRestrictions.CertificateRestrictions += $setting
                        }
                    }
                }

                If ($policy.servicePrincipalRestrictions) {
                    If ($policy.servicePrincipalRestrictions.passwordCredentials) {
                        $count = 0

                        ForEach ($restriction in $policy.servicePrincipalRestrictions.passwordCredentials) {
                            $count ++
                            $setting = @{
                                $restriction.restrictionType = @{
                                    State                       = $restriction.state
                                    RestrictForAppsCreatedAfter = $restriction.restrictForAppsCreatedAfterDateTime
                                    MaxLifetime                 = $restriction.maxLifetime
                                }
                            }

                            If (! [string]::IsNullOrEmpty($restriction.excludeActors)) {
                                $setting.$($restriction.restrictionType) | Add-Member -MemberType NoteProperty -Name ExcludeActors -Value $restriction.excludeActors
                            }

                            $result.servicePrincipalRestrictions.PasswordRestrictions += $setting
                        }
                    }

                    If ($policy.servicePrincipalRestrictions.keyCredentials) {
                        ForEach ($restriction in $policy.servicePrincipalRestrictions.keyCredentials) {
                            $count ++
                            $setting = @{
                                $restriction.restrictionType = @{
                                    State                          = $restriction.state
                                    RestrictForAppsCreatedAfter    = $restriction.restrictForAppsCreatedAfterDateTime
                                    MaxLifetime                    = $restriction.maxLifetime
                                    CertificateAppConfigurationIds = $restriction.certificateBasedApplicationConfigurationIds -join ','
                                }
                            }

                            If (! [string]::IsNullOrEmpty($restriction.excludeActors)) {
                                $setting.$($restriction.restrictionType) | Add-Member -MemberType NoteProperty -Name ExcludeActors -Value $restriction.excludeActors
                            }

                            $result.servicePrincipalRestrictions.CertificateRestrictions += $setting
                        }
                    }
                }

                $results += $result
            }
        }
        Else {
            # This branch runs when the default tenant policy IS enabled (the top-level
            # If gates on ! isEnabled).
            $finding.AffectedObjects.Add("Default Tenant Application Management policy is enabled")
            $discriminator = 'DefaultPolicyReported'
        }

        If ($results) {
            $finding.AffectedObjects.AddRange($results)
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            If ($discriminator -in @('CustomPoliciesEnabled', 'DefaultPolicyReported', 'DefaultPolicyState')) { Return $null }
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

return Inspect-AppManagementPolicies
