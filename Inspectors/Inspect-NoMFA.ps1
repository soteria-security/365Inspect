$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-NoMFA {
    Try {
        # Query Security defaults to see if it's enabled. If it is, skip this check.
        $unenforced_users = @()
        $results = @()
        $discriminator = $null

        $secureDefault = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy")
        # SOTERIA-VERIFIED 2026-10-20: resolved through the shared rule table. The former
        # -match "AAD_PREMIUM*" read /subscribedSkus raw and flattened every service plan, so a
        # cancelled or zero-seat subscription still counted as held and this inspector contradicted
        # every gated one in the same run. The rule table applies capabilityStatus and prepaidUnits.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        If ($licensed) {
            $MFAviaCA = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value | Where-Object { ($_.state -eq "Enabled") -and ($_.conditions.users.includeusers -eq "All") -and ($_.grantcontrols.builtincontrols -eq "Mfa") }

            # Compensating controls (Security Defaults, or an all-users MFA Conditional Access
            # policy) downgrade severity but do not suppress the finding: exclusions, break-glass
            # accounts, and registration lag leave unregistered accounts exposed.
            $unenforced_users = [System.Collections.ArrayList]::new()

            $regUri = "https://$(@($global:graphURI))/beta/reports/authenticationMethods/userRegistrationDetails"
            While ($regUri) {
                $query = (Invoke-GraphRequest -Method GET -Uri $regUri)
                ($query.Value | Where-Object { $_.isMfaRegistered -eq $false }) | ForEach-Object {
                    $null = $unenforced_users.Add($_)
                }
                $regUri = $query.'@odata.nextLink'
            }

            If (($unenforced_users | Measure-Object).Count -gt 0) {
                $unenforced_users | Select-Object @{Name = 'UserPrincipalName'; Expression = { $_.userPrincipalName } }, @{Name = 'DisplayName'; Expression = { $_.userDisplayName } }, @{Name = 'IsMfaRegistered'; Expression = { $_.isMfaRegistered } }, @{Name = 'IsMfaCapable'; Expression = { $_.isMfaCapable } }, @{Name = 'IsAdmin'; Expression = { $_.isAdmin } }, @{Name = 'UserType'; Expression = { $_.userType } }, @{Name = 'DefaultMfaMethod'; Expression = { $_.defaultMfaMethod } }, @{Name = 'MethodsRegistered'; Expression = { $_.methodsRegistered -join ', ' } }, @{Name = 'IsPasswordlessCapable'; Expression = { $_.isPasswordlessCapable } }, @{Name = 'IsSsprEnabled'; Expression = { $_.isSsprEnabled } }, @{Name = 'LastUpdatedDateTime'; Expression = { $_.lastUpdatedDateTime } }, @{Name = 'Id'; Expression = { $_.id } } | Export-Excel -Path (Join-Path $global:deliverables_path 'Users_No_MFA.xlsx') -AutoSize -TableStyle Medium16 -WorksheetName 'Unenforced_Users' -TableName 'Unenforced_Users'
            }

            If (($unenforced_users | Measure-Object).Count -NE 0 -and ($unenforced_users | Measure-Object).Count -lt 35) {
                $results = $unenforced_users.UserPrincipalName
                $finding.AffectedObjects = $results
            }
            ElseIf (($unenforced_users | Measure-Object).Count -NE 0 -and ($unenforced_users | Measure-Object).Count -ge 35) {
                $finding.AffectedObjects = "$($unenforced_users.Count) user accounts returned. See supplemental document <i>Client Deliverables\Users_No_MFA.xlsx</i> for complete details."
            }

            If (($unenforced_users | Measure-Object).Count -NE 0) {
                If ($secureDefault.IsEnabled -eq $true) {
                    $discriminator = 'UsersWithoutMfaandSecureDefaults'
                }
                ElseIf ($MFAviaCA) {
                    $discriminator = 'UsersWithoutMfaandCA'
                }
                Else {
                    $discriminator = 'UsersWithoutMfa'
                }
            }
        }
        ElseIf (($secureDefault.IsEnabled -eq $false) -and (-not ($licensed))) {
            $finding.AffectedObjects = "Secure Defaults is not enabled, and the tenant is not licensed to query this information."
            $discriminator = 'NotLicensed'
        }

        If (@($finding.AffectedObjects).Count -gt 0 -and $discriminator) {
            If ($discriminator -eq 'NotLicensed') { Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'; Return $finding }
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $_"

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

return Inspect-NoMFA
