$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAPolicies_userrisk {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2' -Catalog @(Get-TenantLicenseCatalogCached)
        $disabledPolicies = 0
        $reportOnlyPolicies = 0
        $noAction = 0
        $discriminator = $null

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

                $discriminator = 'SecurityDefaultsEnabled'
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

                $discriminator = 'NoPoliciesExist'
            }
            else {
                $policies = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value | Where-Object { ($null -ne $_.conditions.userRiskLevels) -and (($_.conditions.userRiskLevels -eq 'high') -or ($_.conditions.userRiskLevels -eq 'medium')) })

                $totalCount = ($policies | Measure-Object).Count

                If ($totalCount -gt 0) {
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

                        # Enabled policies that do not require a password change for risky users
                        If ((($result.Prop.UserRisk -contains 'high') -or ($result.Prop.UserRisk -contains 'medium')) -and ($result.Prop.GrantConditions -notcontains 'passwordChange') -and ($result.Prop.State -eq 'enabled')) {
                            $results.Add($result)
                            $noAction += 1
                        }

                        # Disabled Policies
                        If ((($result.Prop.UserRisk -contains 'high') -or ($result.Prop.UserRisk -contains 'medium')) -and ($result.Prop.State -eq 'disabled')) {
                            $results.Add($result)
                            $disabledPolicies += 1
                        }

                        # Report Only Policies
                        If ((($result.Prop.UserRisk -contains 'high') -or ($result.Prop.UserRisk -contains 'medium')) -and ($result.Prop.State -eq 'enabledForReportingButNotEnforced')) {
                            $results.Add($result)
                            $reportOnlyPolicies += 1
                        }
                    }

                    If (($noAction -ge 1) -and (! $reportOnlyPolicies -and ! $disabledPolicies)) {
                        $discriminator = 'NoPolicyMitigatesUserRisk'
                    }
                    If ($disabledPolicies -and (! $reportOnlyPolicies)) {
                        $discriminator = 'PoliciesDisabled'
                    }
                    If ((! $disabledPolicies) -and $reportOnlyPolicies) {
                        $discriminator = 'PoliciesNotEnforced'
                    }
                    If ($disabledPolicies -and $reportOnlyPolicies) {
                        $discriminator = 'PoliciesDisabledAndReportOnly'
                    }
                }
                Else {
                    # No Conditional Access policy targets user risk at all.
                    $results.Add([PSCustomObject]@{
                            Name  = "No Conditional Access policies target user risk"
                            Prop  = [PSCustomObject]@{
                                'User Risk Policies Count' = $totalCount
                            }
                            State = ''
                        })
                    $discriminator = 'NoPolicyMitigatesUserRisk'
                }
            }
        }
        Else {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - No Conditional Access Policies Mitigate User Risk'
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
            If ($null -ne $discriminator) {
                If ($discriminator -in @('PoliciesDisabledAndReportOnly')) { Return $null }
            }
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

return Inspect-CAPolicies_userrisk
