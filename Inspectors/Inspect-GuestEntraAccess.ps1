$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-GuestEntraAccess {
    Try {
        $authPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/AuthorizationPolicy").Value
        $caPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/policies").Value | Where-Object { ($_.Conditions.Applications.IncludeApplications -eq '797f4846-ba00-4fd7-ba43-dac1f8f63013') -or ($_.Conditions.Applications.IncludeApplications -eq 'MicrosoftAdminPortals') }

        $dangerousDefaults = [System.Collections.Generic.List[Object]]::new()

        If (! $caPolicy) {
            $dangerousDefaults.Add("No Conditional Access Policy exists to restrict Guest access to Azure Active Directory or Entra.")
        }
        Else {
            $guestPolicies = $caPolicy | Where-Object { ($_.conditions.users.includeUsers -eq 'all') -and ($caPolicy.conditions.users.includeGuestsOrExternalUsers) }

            If (! $guestPolicies) {
                $dangerousDefaults.Add("No Conditional Access Policy exists to restrict Guest access to Azure Active Directory or Entra.")
            }
            Else {
                foreach ($policy in $caPolicy) {
                    $targetUsers = $policy.conditions.users

                    If ($targetUsers.includeGuestsOrExternalUsers.guestOrExternalUserTypes -ne 'internalGuest,b2bCollaborationGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider') {
                        $dangerousDefaults.Add("Conditional Access Policy ($($policy.displayName)) to restrict Guest access to Azure Active Directory or Entra exists but does not target all guest types.")
                    }
                    Else {
                        If ($policy.State -eq 'disabled') {
                            $dangerousDefaults.Add("Conditional Access Policy ($($policy.displayName)) to restrict Guest access to Azure Active Directory or Entra exists in a disabled state.")
                        }
                        ElseIf ($policy.State -eq 'enabledForReportingButNotEnforced') {
                            $dangerousDefaults.Add("Conditional Access Policy ($($policy.displayName)) to restrict Guest access to Azure Active Directory or Entra exists in a report-only state.")
                        }
                    }
                }
            }
        }

        If ($dangerousDefaults.count -ne 0) {
            $finding.AffectedObjects = $dangerousDefaults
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

Return Inspect-GuestEntraAccess
