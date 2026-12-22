$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-PhishingResistantAuthStrength {
    Try {
        # Microsoft phishing-resistant authentication method set per the auth-strength reference.
        $phishingResistantMethods = @(
            'windowsHelloForBusiness',
            'fido2',
            'x509CertificateMultiFactor',
            'deviceBasedPush'
        )

        # Privileged role template IDs (stable Microsoft GUIDs).
        # These are the four roles that can grant admin consent and modify application permissions.
        $privilegedRoleTemplates = @{
            '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
            'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
            '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'
            '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        # 1. Skip if Security Defaults is enforced.
        $errorMark = $Error.Count
        Try {
            $securityDefaults = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/identitySecurityDefaultsEnforcementPolicy"
            if ($securityDefaults.isEnabled -eq $true) {
                Return $null
            }
        }
        Catch {
            # Continue - if we can't read this, assume Security Defaults is off (default for tenants with CA in use).
            Write-Warning "Inspect-PhishingResistantAuthStrength: Invoke-GraphRequest failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        # 2. License precondition: Authentication Strengths require Entra ID P1/P2.
        # SOTERIA-VERIFIED 2026-10-20: resolved through the shared rule table rather than a raw
        # /subscribedSkus scan, so a cancelled or zero-seat subscription is not counted as held and
        # this inspector cannot disagree with a gated one in the same run. The catalog is read once.
        $hasPremium = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        if (-not $hasPremium) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Authentication Strengths Not Available - Tenant Lacks Entra ID P1/P2'
                    Prop  = [PSCustomObject]@{
                        'Detail'         = 'Authentication Strengths and Conditional Access require Microsoft Entra ID Premium P1 or P2. The tenant does not appear to be licensed.'
                        'Recommendation' = 'Acquire Entra ID Premium P1 (or P2 for risk-based features) before relying on Conditional Access for phishing-resistant authentication enforcement.'
                    }
                    State = ''
                })
            $finding.AffectedObjects = $rows
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        # 3. Enumerate authentication strength policies.
        $authStrengths = [System.Collections.Generic.List[Object]]::new()
        $errorMark2 = $Error.Count
        Try {
            $authStrengthsQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/authenticationStrengthPolicies")
            if ($null -ne $authStrengthsQuery.Value) { $authStrengths.AddRange($authStrengthsQuery.Value) }
            while ($null -ne $authStrengthsQuery.'@odata.nextlink') {
                $authStrengthsQuery = (Invoke-GraphRequest -Method GET -Uri "$($authStrengthsQuery.'@odata.nextlink')")
                if ($null -ne $authStrengthsQuery.Value) { $authStrengths.AddRange($authStrengthsQuery.Value) }
            }
        }
        Catch {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Authentication Strength Policies - Unable to Retrieve'
                    Prop  = [PSCustomObject]@{
                        'Detail'         = "Could not retrieve /policies/authenticationStrengthPolicies: $($_.Exception.Message)"
                        'Recommendation' = 'Confirm Policy.Read.All scope is granted to the inspector identity, then re-run.'
                    }
                    State = ''
                })
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
        }

        # Identify phishing-resistant strengths.
        $phishingResistantStrengthIds = [System.Collections.Generic.List[String]]::new()
        $phishingResistantStrengthNames = [System.Collections.Generic.List[String]]::new()
        foreach ($s in $authStrengths) {
            $combos = @($s.allowedCombinations)
            if ($combos.Count -eq 0) { continue }

            # A combination string is one or more methods joined by commas (e.g. "fido2" or "password,microsoftAuthenticatorPush").
            # The strength is phishing-resistant only if EVERY allowed combination consists exclusively of phishing-resistant methods.
            $allCombosResistant = $true
            foreach ($combo in $combos) {
                $methods = @($combo -split ',\s*')
                foreach ($method in $methods) {
                    if ($phishingResistantMethods -notcontains $method) {
                        $allCombosResistant = $false
                        break
                    }
                }
                if (-not $allCombosResistant) { break }
            }

            if ($allCombosResistant) {
                $phishingResistantStrengthIds.Add($s.id)
                $phishingResistantStrengthNames.Add($s.displayName)
            }
        }

        if ($phishingResistantStrengthIds.Count -eq 0) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'No Phishing-Resistant Authentication Strength Defined'
                    Prop  = [PSCustomObject]@{
                        'Detail'                  = 'No authentication strength was found whose allowed combinations are restricted exclusively to phishing-resistant methods (FIDO2, Windows Hello for Business, certificate-based MFA, device-based push).'
                        'BuiltInPhishResistantId' = '00000000-0000-0000-0000-000000000004'
                        'Recommendation'          = 'Use the built-in Phishing-resistant MFA strength (id 00000000-0000-0000-0000-000000000004) or define a custom strength in the Entra portal under Protection > Authentication methods > Authentication strengths.'
                    }
                    State = ''
                })
        }

        # 4. Enumerate enabled CA policies and find those that reference a phishing-resistant strength.
        $caPolicies = [System.Collections.Generic.List[Object]]::new()
        $errorMark3 = $Error.Count
        Try {
            $caQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/conditionalAccessPolicies")
            if ($null -ne $caQuery.Value) { $caPolicies.AddRange($caQuery.Value) }
            while ($null -ne $caQuery.'@odata.nextlink') {
                $caQuery = (Invoke-GraphRequest -Method GET -Uri "$($caQuery.'@odata.nextlink')")
                if ($null -ne $caQuery.Value) { $caPolicies.AddRange($caQuery.Value) }
            }
        }
        Catch {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Conditional Access Policies - Unable to Retrieve'
                    Prop  = [PSCustomObject]@{
                        'Detail'         = "Could not retrieve /policies/conditionalAccessPolicies: $($_.Exception.Message)"
                        'Recommendation' = 'Confirm Policy.Read.All scope is granted to the inspector identity, then re-run.'
                    }
                    State = ''
                })
            While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
        }

        $phishingResistantPolicies = @($caPolicies | Where-Object {
                $_.state -eq 'enabled' -and
                $null -ne $_.grantControls.authenticationStrength.id -and
                $phishingResistantStrengthIds -contains $_.grantControls.authenticationStrength.id
            })

        if ($phishingResistantStrengthIds.Count -gt 0 -and $phishingResistantPolicies.Count -eq 0) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Phishing-Resistant Strength Defined But Not Used by Any Conditional Access Policy'
                    Prop  = [PSCustomObject]@{
                        'StrengthsAvailable' = ($phishingResistantStrengthNames -join ', ')
                        'Recommendation'     = 'Create or update a Conditional Access policy that targets privileged roles with the phishing-resistant strength as its grant control.'
                    }
                    State = ''
                })
        }

        # 5. Coverage check per privileged role.
        $rolesUncovered = [System.Collections.Generic.List[String]]::new()
        foreach ($roleId in $privilegedRoleTemplates.Keys) {
            $roleName = $privilegedRoleTemplates[$roleId]
            $covered = $false
            foreach ($p in $phishingResistantPolicies) {
                $includeRoles = @($p.conditions.users.includeRoles)
                $excludeRoles = @($p.conditions.users.excludeRoles)
                $includeAllUsers = ($p.conditions.users.includeUsers -contains 'All')

                $rolesCoveredByPolicy = ($includeRoles -contains $roleId) -or ($includeAllUsers -and $excludeRoles -notcontains $roleId)
                if ($rolesCoveredByPolicy) {
                    # Confirm the policy's app scope is broad enough - All apps or Office365 covers consent contexts.
                    $apps = $p.conditions.applications.includeApplications
                    $appsCovered = ($apps -contains 'All') -or ($apps -contains 'Office365') -or ($apps -contains 'MicrosoftAdminPortals')
                    if ($appsCovered) {
                        $covered = $true
                        break
                    }
                }
            }
            if (-not $covered) {
                $rolesUncovered.Add($roleName)
            }
        }

        if ($rolesUncovered.Count -gt 0) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Privileged Roles Not Covered by Phishing-Resistant Conditional Access'
                    Prop  = [PSCustomObject]@{
                        'UncoveredRoles' = ($rolesUncovered -join ', ')
                        'CoveredBy'      = if ($phishingResistantPolicies.Count -gt 0) { (($phishingResistantPolicies | ForEach-Object { $_.displayName }) -join ', ') } else { 'No phishing-resistant CA policies' }
                        'Recommendation' = 'Update an existing phishing-resistant Conditional Access policy to include the listed admin roles, or create a new policy that targets these role templates with All cloud apps as the application scope.'
                    }
                    State = ''
                })
        }

        # 6. Coverage check for the Register Security Info user action.
        $registerSecurityInfoCovered = $false
        foreach ($p in $phishingResistantPolicies) {
            $userActions = @($p.conditions.applications.includeUserActions)
            if ($userActions -contains 'urn:user:registersecurityinfo') {
                $registerSecurityInfoCovered = $true
                break
            }
        }
        if (-not $registerSecurityInfoCovered) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Register Security Info Action Not Gated by Phishing-Resistant Authentication'
                    Prop  = [PSCustomObject]@{
                        'Detail'         = 'No enabled Conditional Access policy targets the urn:user:registersecurityinfo user action with a phishing-resistant authentication strength. Without this, an attacker who phishes a legacy MFA prompt can register a new authenticator and persist.'
                        'Recommendation' = 'Create a Conditional Access policy targeting all users (or at minimum administrators), the user action urn:user:registersecurityinfo, and require the phishing-resistant authentication strength.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $hasNoStrength = $rows | Where-Object { $_.Name -eq 'No Phishing-Resistant Authentication Strength Defined' }
            $hasGlobalAdminUncovered = $rows | Where-Object { $_.Prop.UncoveredRoles -match 'Global Administrator' }
            $hasOtherAdminUncovered = $rows | Where-Object { $_.Name -eq 'Privileged Roles Not Covered by Phishing-Resistant Conditional Access' }

            $finding.AffectedObjects = $rows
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

Return Inspect-PhishingResistantAuthStrength
