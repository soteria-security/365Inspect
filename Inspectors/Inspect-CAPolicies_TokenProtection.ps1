$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAPolicies_TokenProtection {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)
        $enforcedPolicies = 0
        $disabledPolicies = 0
        $reportOnlyPolicies = 0
        $discriminator = $null

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - No Conditional Access Policies Found Enforcing Token Protection'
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
            $results = [System.Collections.Generic.List[Object]]::new()

            $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value

            If ($secureDefault.IsEnabled -eq $true) {
                $secDef = [PSCustomObject]@{
                    Name  = "Secure Defaults Enabled. Conditional Access Not Supported."
                    Prop  = [PSCustomObject]@{
                        'Secure Defaults Enabled' = $secureDefault.IsEnabled
                    }
                    State = ''
                }

                $results.Add($secDef)

                $discriminator = 'SecureDefaultsEnabled'
            }
            ElseIf (($secureDefault.IsEnabled -eq $false) -and (($conditionalAccess | Measure-Object).count -eq 0)) {
                $secDef = [PSCustomObject]@{
                    Name  = "No Conditional Access Policies Exist"
                    Prop  = [PSCustomObject]@{
                        'Secure Defaults Enabled'           = $secureDefault.IsEnabled
                        'Conditional Access Policies Count' = ($conditionalAccess | Measure-Object).count
                    }
                    State = ''
                }

                $results.Add($secDef)

                $discriminator = 'NoPolicies'
            }
            else {
                Foreach ($policy in $conditionalAccess) {
                    $sessionControls = $policy.sessionControls

                    $requiresTokenProtection = ($null -ne $sessionControls.secureSignInSession) -and ($sessionControls.secureSignInSession.isEnabled -eq $true)

                    If (-not $requiresTokenProtection) {
                        $result = [PSCustomObject]@{
                            Name  = [string]$policy.displayName
                            Prop  = [PSCustomObject]@{
                                State           = $policy.State
                                TokenProtection = 'None'
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                    ElseIf ($policy.State -eq 'enabled') {
                        $enforcedPolicies += 1
                    }
                    ElseIf ($policy.State -eq 'disabled') {
                        $disabledPolicies += 1

                        $result = [PSCustomObject]@{
                            Name  = [string]$policy.displayName
                            Prop  = [PSCustomObject]@{
                                State           = $policy.State
                                TokenProtection = 'Required'
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                    ElseIf ($policy.State -eq 'enabledForReportingButNotEnforced') {
                        $reportOnlyPolicies += 1

                        $result = [PSCustomObject]@{
                            Name  = [string]$policy.displayName
                            Prop  = [PSCustomObject]@{
                                State           = $policy.State
                                TokenProtection = 'Required'
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                }

                If ($enforcedPolicies -ge 1) {
                    $discriminator = $null
                }
                ElseIf ($disabledPolicies -and $reportOnlyPolicies) {
                    $discriminator = 'DisabledAndReportOnly'
                }
                ElseIf ($disabledPolicies) {
                    $discriminator = 'DisabledOnly'
                }
                ElseIf ($reportOnlyPolicies) {
                    $discriminator = 'ReportOnlyOnly'
                }
                Else {
                    $discriminator = 'NoSessionControls'
                }
            }
        }

        $finding.AffectedObjects = $results

        If ($null -eq $discriminator) {
            Return $null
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

return Inspect-CAPolicies_TokenProtection
