$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DangerousDefaults {
    Try {
        $permissions = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/AuthorizationPolicy").Value.defaultUserRolePermissions
        $authPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/AuthorizationPolicy").Value
        $caPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/policies").Value | Where-Object { $_.Conditions.Applications.IncludeApplications -eq 'MicrosoftAdminPortals'<#'797f4846-ba00-4fd7-ba43-dac1f8f63013'#> }
        $tenantCreation = $permissions.allowedToCreateTenants

        $dangerousDefaults = [System.Collections.Generic.List[Object]]::new()

        $hasEnabledPolicy = $caPolicy | Where-Object { $_.State -eq 'enabled' }

        If (! $caPolicy) {
            $dangerousDefaults.Add("No Conditional Access Policy exists to restrict non-administrator access to Entra ID.")
        }
        ElseIf (! $hasEnabledPolicy) {
            foreach ($policy in $caPolicy) {
                If ($policy.State -eq 'disabled') {
                    $dangerousDefaults.Add("Conditional Access Policy ($($policy.displayName)) to restrict non-administrator access to Entra ID exists in a disabled state.")
                }
                ElseIf ($policy.State -eq 'enabledForReportingButNotEnforced') {
                    $dangerousDefaults.Add("Conditional Access Policy ($($policy.displayName)) to restrict non-administrator access to Entra ID exists in a report-only state.")
                }
            }
        }

        if ($permissions.AllowedToCreateSecurityGroups -eq $true) {
            $dangerousDefaults.Add("Users can create security groups")
        }
        if ($permissions.AllowedToCreateApps -eq $true) {
            $dangerousDefaults.Add("Users are allowed to create and register applications")
        }
        if ($authPolicy.AllowEmailVerifiedUsersToJoinOrganization -eq $true) {
            $dangerousDefaults.Add("Users with a verified mail domain can join the tenant")
        }
        if ($authPolicy.AllowInvitesFrom -like "everyone") {
            $dangerousDefaults.Add("Guests can invite other guests into the tenant")
        }
        if ($tenantCreation -eq $true) {
            $dangerousDefaults.Add("Users are allowed to create new Azure Active Directory Tenants.")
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

return Inspect-DangerousDefaults
