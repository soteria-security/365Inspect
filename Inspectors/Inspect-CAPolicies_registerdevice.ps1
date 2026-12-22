$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-CAPolicies_registerdevice {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: resolved through the shared rule table. The former
        # -match "AAD_PREMIUM*" read /subscribedSkus raw and flattened every service plan, so a
        # cancelled or zero-seat subscription still counted as held and this inspector contradicted
        # every gated one in the same run. The rule table applies capabilityStatus and prepaidUnits.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        $disabledPolicies = 0
        $reportOnlyPolicies = 0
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

                $discriminator = 'SecureDefaultsEnabled'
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

                $discriminator = 'NoPolicies'
            }
            else {
                $totalCount = ($conditionalAccess | Measure-Object).Count
                $noAction = 0

                Foreach ($policy in $conditionalAccess) {
                    $actions = $policy.conditions.applications.includeUserActions
                    If ('urn:user:registerdevice' -ne $actions) {
                        $noAction += 1
                    }
                    Elseif (($actions -eq 'urn:user:registerdevice') -and ($policy.State -eq 'disabled')) {
                        $disabledPolicies += 1

                        $result = [PSCustomObject]@{
                            Name  = [string]$policy.displayName
                            Prop  = [PSCustomObject]@{
                                State = $policy.State
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                    Elseif (($actions -eq 'urn:user:registerdevice') -and ($policy.State -eq 'enabledForReportingButNotEnforced')) {
                        $reportOnlyPolicies += 1

                        $result = [PSCustomObject]@{
                            Name  = [string]$policy.displayName
                            Prop  = [PSCustomObject]@{
                                State = $policy.State
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                }

                If (($noAction -eq $totalCount) -and (! $reportOnlyPolicies -and ! $disabledPolicies)) {
                    $discriminator = 'NoMfaPolicies'
                    $results.Add([PSCustomObject]@{
                            Name  = "No Conditional Access policy requires MFA for device registration"
                            Prop  = [PSCustomObject]@{
                                'Conditional Access Policies Count' = $totalCount
                            }
                            State = ''
                        })
                }
                If ($disabledPolicies -and (! $reportOnlyPolicies)) {
                    $discriminator = 'DisabledOnly'
                }
                If ((! $disabledPolicies) -and $reportOnlyPolicies) {
                    $discriminator = 'ReportOnlyOnly'
                }
                If ($disabledPolicies -and $reportOnlyPolicies) {
                    $discriminator = 'DisabledAndReportOnly'
                }
            }

            $finding.AffectedObjects = $results
        }
        Else {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - No Conditional Access Policies Require MFA for Device Registration'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable Conditional Access.'
                    }
                    State = ''
                })
            $discriminator = 'NotLicensed'
        }

        If ($null -ne $discriminator) {
            If ($discriminator -eq 'NotLicensed') { Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'; Return $finding }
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

return Inspect-CAPolicies_registerdevice
