$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-GuestEntraAccess {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = "Acquire $('Microsoft Entra ID P1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }
        $authPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/AuthorizationPolicy").Value
        $caPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/policies").Value | Where-Object { ($_.Conditions.Applications.IncludeApplications -eq '797f4846-ba00-4fd7-ba43-dac1f8f63013') -or ($_.Conditions.Applications.IncludeApplications -eq 'MicrosoftAdminPortals') }

        $dangerousDefaults = [System.Collections.Generic.List[Object]]::new()
        $findingKey = $null

        If (! $caPolicy) {
            $dangerousDefaults.Add("No Conditional Access Policy exists to restrict Guest access to Azure Active Directory or Entra.")
            $findingKey = 'GuestAccessNotRestricted'
        }
        Else {
            $guestPolicies = $caPolicy | Where-Object { ($_.conditions.users.includeUsers -eq 'all') -and ($_.conditions.users.includeGuestsOrExternalUsers) }

            If (! $guestPolicies) {
                $dangerousDefaults.Add("No Conditional Access Policy exists to restrict Guest access to Azure Active Directory or Entra.")
                $findingKey = 'GuestAccessNotRestricted'
            }
            Else {
                # Worst state wins across policies: GuestAccessRestrictionNotEnforced (High)
                # outranks GuestAccessNotFullyRestricted (Medium).
                foreach ($policy in $caPolicy) {
                    $targetUsers = $policy.conditions.users

                    If ($targetUsers.includeGuestsOrExternalUsers.guestOrExternalUserTypes -ne 'internalGuest,b2bCollaborationGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider') {
                        $dangerousDefaults.Add("Conditional Access Policy ($($policy.displayName)) to restrict Guest access to Azure Active Directory or Entra exists but does not target all guest types.")
                        If ($null -eq $findingKey) { $findingKey = 'GuestAccessNotFullyRestricted' }
                    }
                    Else {
                        If ($policy.State -eq 'disabled') {
                            $dangerousDefaults.Add("Conditional Access Policy ($($policy.displayName)) to restrict Guest access to Azure Active Directory or Entra exists in a disabled state.")
                            $findingKey = 'GuestAccessRestrictionNotEnforced'
                        }
                        ElseIf ($policy.State -eq 'enabledForReportingButNotEnforced') {
                            $dangerousDefaults.Add("Conditional Access Policy ($($policy.displayName)) to restrict Guest access to Azure Active Directory or Entra exists in a report-only state.")
                            $findingKey = 'GuestAccessRestrictionNotEnforced'
                        }
                    }
                }
            }
        }

        If ($dangerousDefaults.count -ne 0) {
            $finding.AffectedObjects = $dangerousDefaults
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

Return Inspect-GuestEntraAccess
