$ErrorActionPreference = "Stop"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-CAPolicies_legacyauth {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - No Conditional Access Policies Block Legacy Authentication'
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

            # Security Defaults blocks legacy authentication protocols tenant-wide, so when it is
            # enabled the control is already satisfied and no Conditional Access policy is required.
            If ($secureDefault.IsEnabled -eq $true) {
                Return $null
            }

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value

            If (($conditionalAccess | Measure-Object).Count -eq 0) {
                $finding.AffectedObjects = "No Conditional Access policies were found, and Security Defaults is disabled."
            }
            Else {
                $legacyScopedCount = 0
                $activeBlockFound = $false
                $disabledPolicies = [System.Collections.Generic.List[Object]]::new()
                $nonBlockingPolicies = [System.Collections.Generic.List[Object]]::new()

                Foreach ($policy in $conditionalAccess) {
                    $clientAppTypes = $policy.conditions.clientAppTypes
                    # A policy targets legacy authentication when it scopes to the two legacy client
                    # app types: exchangeActiveSync and other.
                    If (-not (($clientAppTypes -contains 'exchangeActiveSync') -and ($clientAppTypes -contains 'other'))) {
                        Continue
                    }

                    $legacyScopedCount += 1
                    $blocks = $policy.grantControls.builtInControls -contains 'block'
                    $enabled = $policy.state -eq 'enabled'

                    If ($enabled -and $blocks) {
                        $activeBlockFound = $true
                        Break
                    }
                    ElseIf ($blocks) {
                        $disabledPolicies.Add("$($policy.displayName) blocks legacy authentication but is not enabled.")
                    }
                    ElseIf ($enabled) {
                        $nonBlockingPolicies.Add("$($policy.displayName) targets legacy authentication but does not block it.")
                    }
                    Else {
                        $disabledPolicies.Add("$($policy.displayName) targets legacy authentication but is not enabled and does not block it.")
                    }
                }

                If ($activeBlockFound) {
                    Return $null
                }
                ElseIf ($legacyScopedCount -eq 0) {
                    $finding.AffectedObjects = "No Conditional Access policies target and block legacy authentication."
                }
                ElseIf ($disabledPolicies -and $nonBlockingPolicies) {
                    $finding.AffectedObjects = @($disabledPolicies) + @($nonBlockingPolicies)
                }
                ElseIf ($disabledPolicies) {
                    $finding.AffectedObjects = $disabledPolicies
                }
                ElseIf ($nonBlockingPolicies) {
                    $finding.AffectedObjects = $nonBlockingPolicies
                }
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

Return Inspect-CAPolicies_legacyauth
