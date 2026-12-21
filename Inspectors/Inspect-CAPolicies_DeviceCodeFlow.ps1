$ErrorActionPreference = "Stop"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAPolicies_DeviceCodeFlow {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)
        $discriminator = $null

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - No Conditional Access Policies Enforce Device Code Authentication Restrictions'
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

            $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value

            If ($secureDefault.IsEnabled -eq $true) {
                $finding.AffectedObjects = "Secure Defaults is enabled. Conditional Access is not supported, so no policy can restrict Device Code Authentication flows."
                $discriminator = 'SecureDefaultsEnabled'
            }
            ElseIf (($secureDefault.IsEnabled -eq $false) -and ($conditionalAccess.count -eq 0)) {
                $finding.AffectedObjects = "No Conditional Access Policies found, and Secure Defaults is disabled"
                $discriminator = 'NoPolicies'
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
                    $discriminator = 'NoneBlock'
                    $finding.AffectedObjects = "No policies block the Device Code Authentication flow."
                }
                If ($disabledPolicies -and (! $alternatePolicies)) {
                    $discriminator = 'DisabledOnly'
                    $finding.AffectedObjects = $disabledPolicies
                }
                ElseIf ($disabledPolicies -and $alternatePolicies) {
                    $discriminator = 'DisabledAndAlternate'
                    $finding.AffectedObjects = @($disabledPolicies) + @($alternatePolicies)
                }
                ElseIf ($alternatePolicies -and (! $disabledPolicies)) {
                    $discriminator = 'AlternateOnly'
                    $finding.AffectedObjects = $alternatePolicies
                }
            }

            If ($null -ne $discriminator) {
                If ($discriminator -in @('NoPolicies')) { Return $null }
            }

            If (@($finding.AffectedObjects).Count -gt 0) {
                Return $finding
            }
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

Return Inspect-CAPolicies_DeviceCodeFlow
