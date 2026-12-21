$ErrorActionPreference = "Stop"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

# Returns $true if any enabled policy in the evaluate response enforces a strong access control.
# Strong controls: block, MFA, compliant device, domain-joined device, or authentication strength.
# Excluded: compliantApplication / approvedApplication (restrict app type, not auth assurance).
# Report-only (enabledForReportingButNotEnforced) policies are intentionally excluded.
Function Test-HasStrongControl {
    param (
        [array]$EvaluatedPolicies
    )

    $enforced = $EvaluatedPolicies | Where-Object { $_.state -eq "enabled" }

    foreach ($policy in $enforced) {
        $grant = $policy.grantControls
        if ($null -eq $grant) { continue }

        if ($grant.builtInControls -contains "block")              { return $true }
        if ($grant.builtInControls -contains "mfa")                { return $true }
        if ($grant.builtInControls -contains "compliantDevice")    { return $true }
        if ($grant.builtInControls -contains "domainJoinedDevice") { return $true }

        # authenticationStrength replaces the legacy mfa built-in control in newer policies
        if (($null -ne $grant.authenticationStrength) -and
            ($grant.authenticationStrength.requirementsSatisfied -contains "mfa")) {
            return $true
        }
    }

    return $false
}

Function Inspect-CAWhatIfGapAnalysis {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding definitions
        # declare, resolved through the shared rule table rather than a token comparison kept here. One
        # vocabulary, one place to correct a rule, and the catalog is read once per run.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Conditional Access What-If Gap Analysis: High-Risk Scenarios Not Controlled'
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

        # Sample up to 5 enabled, non-guest Member users to use as evaluation subjects.
        # Using 5 users provides enough breadth to distinguish systemic gaps from user-scoped policy exemptions.
        $sampleUsers = (Invoke-GraphRequest -Method GET -Uri (
            "https://$(@($global:graphURI))/beta/users" +
            "?`$filter=accountEnabled eq true and userType eq 'Member'" +
            "&`$select=id,displayName,userPrincipalName" +
            "&`$top=5"
        )).Value

        # High-risk scenario definitions. Each scenario drives one evaluate POST per sampled user.
        # RiskTier drives the severity of findings; partial gaps (only some users affected) are
        # downgraded one tier (Critical -> High, High -> Medium).
        $scenarios = @(
            @{
                Name     = "Legacy Auth: Exchange ActiveSync (EAS)"
                RiskTier = "Critical"
                Body     = @{
                    appliedPoliciesOnly                  = $true
                    signInIdentity       = @{
                        "@odata.type" = "#microsoft.graph.userSignIn"
                        userId        = ""
                    }
                    signInConditions    = @{
                        signInRiskLevel  = "none"
                        userRiskLevel    = "none"
                        clientAppType    = "exchangeActiveSync"
                    }
                    signInContext = @{
                        "@odata.type"       = "#microsoft.graph.applicationContext"
                        includeApplications = @("00000002-0000-0ff1-ce00-000000000000")
                    }
                }
            },
            @{
                Name     = "Legacy Auth: Other Legacy Clients (IMAP, POP, SMTP Auth)"
                RiskTier = "Critical"
                Body     = @{
                    appliedPoliciesOnly                  = $true
                    signInIdentity       = @{
                        "@odata.type" = "#microsoft.graph.userSignIn"
                        userId        = ""
                    }
                    signInConditions    = @{
                        signInRiskLevel  = "none"
                        userRiskLevel    = "none"
                        clientAppType    = "other"
                    }
                    signInContext = @{
                        "@odata.type"       = "#microsoft.graph.applicationContext"
                        includeApplications = @("00000002-0000-0ff1-ce00-000000000000")
                    }
                }
            },
            @{
                Name     = "High Sign-In Risk: Browser"
                RiskTier = "Critical"
                Body     = @{
                    appliedPoliciesOnly                  = $true
                    signInIdentity       = @{
                        "@odata.type" = "#microsoft.graph.userSignIn"
                        userId        = ""
                    }
                    signInConditions    = @{
                        signInRiskLevel  = "high"
                        userRiskLevel    = "none"
                        clientAppType    = "browser"
                    }
                    signInContext = @{
                        "@odata.type"       = "#microsoft.graph.applicationContext"
                        includeApplications = @("00000002-0000-0ff1-ce00-000000000000")
                    }
                }
            },
            @{
                Name     = "Medium Sign-In Risk: Mobile and Desktop Clients"
                RiskTier = "High"
                Body     = @{
                    appliedPoliciesOnly                  = $true
                    signInIdentity       = @{
                        "@odata.type" = "#microsoft.graph.userSignIn"
                        userId        = ""
                    }
                    signInConditions    = @{
                        signInRiskLevel  = "medium"
                        userRiskLevel    = "none"
                        clientAppType    = "mobileAppsAndDesktopClients"
                    }
                    signInContext = @{
                        "@odata.type"       = "#microsoft.graph.applicationContext"
                        includeApplications = @("00000002-0000-0ff1-ce00-000000000000")
                    }
                }
            },
            @{
                Name     = "Device Code Flow: Unmanaged Device Accessing Office 365"
                RiskTier = "Critical"
                Body     = @{
                    appliedPoliciesOnly                  = $true
                    signInIdentity       = @{
                        "@odata.type" = "#microsoft.graph.userSignIn"
                        userId        = ""
                    }
                    signInConditions    = @{
                        signInRiskLevel  = "none"
                        userRiskLevel    = "none"
                        clientAppType    = "other"
                        devicePlatform   = "all"
                    }
                    signInContext = @{
                        "@odata.type"       = "#microsoft.graph.applicationContext"
                        includeApplications = @("00000002-0000-0ff1-ce00-000000000000")
                    }
                }
            },
            @{
                Name     = "Browser Access from Untrusted Network: No MFA Required"
                RiskTier = "High"
                Body     = @{
                    appliedPoliciesOnly                  = $true
                    signInIdentity       = @{
                        "@odata.type" = "#microsoft.graph.userSignIn"
                        userId        = ""
                    }
                    signInConditions    = @{
                        signInRiskLevel  = "none"
                        userRiskLevel    = "none"
                        clientAppType    = "browser"
                        ipAddress        = "8.8.8.8"
                    }
                    signInContext = @{
                        "@odata.type"       = "#microsoft.graph.applicationContext"
                        includeApplications = @("00000002-0000-0ff1-ce00-000000000000")
                    }
                }
            },
            @{
                Name     = "Non-Compliant Device: Mobile and Desktop Clients"
                RiskTier = "High"
                Body     = @{
                    appliedPoliciesOnly                  = $true
                    signInIdentity       = @{
                        "@odata.type" = "#microsoft.graph.userSignIn"
                        userId        = ""
                    }
                    signInConditions    = @{
                        signInRiskLevel  = "none"
                        userRiskLevel    = "none"
                        clientAppType    = "mobileAppsAndDesktopClients"
                    }
                    signInContext = @{
                        "@odata.type"       = "#microsoft.graph.applicationContext"
                        includeApplications = @("00000002-0000-0ff1-ce00-000000000000")
                    }
                }
            },
            @{
                Name     = "High User Risk: Any Modern Auth Access"
                RiskTier = "Critical"
                Body     = @{
                    appliedPoliciesOnly                  = $true
                    signInIdentity       = @{
                        "@odata.type" = "#microsoft.graph.userSignIn"
                        userId        = ""
                    }
                    signInConditions    = @{
                        signInRiskLevel  = "none"
                        userRiskLevel    = "high"
                        clientAppType    = "mobileAppsAndDesktopClients"
                    }
                    signInContext = @{
                        "@odata.type"       = "#microsoft.graph.applicationContext"
                        includeApplications = @("00000002-0000-0ff1-ce00-000000000000")
                    }
                }
            }
        )

        # Track gaps per scenario: how many sampled users had no strong control, and which UPNs.
        $scenarioGapCounts   = @{}
        $scenarioGapUPNs     = @{}
        $scenarioErrorCounts = @{}

        foreach ($scenario in $scenarios) {
            $scenarioGapCounts[$scenario.Name]   = 0
            $scenarioGapUPNs[$scenario.Name]     = [System.Collections.Generic.List[Object]]::new()
            $scenarioErrorCounts[$scenario.Name] = 0
        }

        $totalUserCount = ($sampleUsers | Measure-Object).Count

        If ($totalUserCount -eq 0) {
            Throw "Conditional Access What-If gap analysis could not run: the user sample query returned no enabled Member-type users, so no scenario could be evaluated."
        }

        $evalAttempted = 0
        $evalFailed    = 0
        $lastEvalError = ''

        foreach ($user in $sampleUsers) {
            foreach ($scenario in $scenarios) {
                # Deep-copy the body so each iteration gets its own object (hashtables are reference types).
                $bodyObj = $scenario.Body | ConvertTo-Json -Depth 10 | ConvertFrom-Json
                $bodyObj.signInIdentity.userId = $user.id
                $bodyJson = $bodyObj | ConvertTo-Json -Depth 10 -Compress

                $evalAttempted += 1

                $errorMark = $Error.Count
                Try {
                    $response = Invoke-GraphRequest -Method POST `
                        -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/evaluate" `
                        -Body $bodyJson `
                        -ContentType "application/json"

                    $hasControl = Test-HasStrongControl -EvaluatedPolicies $response.value

                    if (-not $hasControl) {
                        $scenarioGapCounts[$scenario.Name] += 1
                        $scenarioGapUPNs[$scenario.Name].Add($user.userPrincipalName)
                    }
                }
                Catch {
                    $evalFailed += 1
                    $lastEvalError = "$($_.Exception.Message)"
                    $scenarioErrorCounts[$scenario.Name] += 1
                    Write-Warning "CA What-If eval failed for user $($user.userPrincipalName) / scenario '$($scenario.Name)': $_"
                    While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                }
            }
        }

        If ($evalFailed -eq $evalAttempted) {
            Throw "Conditional Access What-If gap analysis could not run: all $($evalAttempted) evaluate call(s) against /identity/conditionalAccess/evaluate failed. Last error: $($lastEvalError)"
        }

        # Build AffectedObjects and determine the overall risk rating.
        $results    = [System.Collections.Generic.List[Object]]::new()
        $maxRating  = "Informational"

        $ratingOrder = @{
            "Critical"      = 5
            "High"          = 4
            "Medium"        = 3
            "Low"           = 2
            "Informational" = 1
        }

        foreach ($scenario in $scenarios) {
            $gapCount       = $scenarioGapCounts[$scenario.Name]
            $errorCount     = $scenarioErrorCounts[$scenario.Name]
            $evaluatedCount = $totalUserCount - $errorCount

            if ($gapCount -eq 0) { continue }

            if ($gapCount -eq $evaluatedCount) {
                $scopeLabel = "Systemic gap ($($gapCount) of $($evaluatedCount) evaluated user(s) affected)"
            }
            else {
                $affectedUPNs = $scenarioGapUPNs[$scenario.Name] -join "; "
                $scopeLabel   = "Partial gap ($($gapCount) of $($evaluatedCount) evaluated user(s) affected: $($affectedUPNs))"
            }

            # Partial gaps are downgraded one tier; they may reflect user-scoped policy exclusions.
            $scenarioRisk = $scenario.RiskTier
            if ($gapCount -lt $evaluatedCount) {
                switch ($scenarioRisk) {
                    "Critical" { $scenarioRisk = "High" }
                    "High"     { $scenarioRisk = "Medium" }
                    "Medium"   { $scenarioRisk = "Low" }
                }
            }

            if ($ratingOrder[$scenarioRisk] -gt $ratingOrder[$maxRating]) {
                $maxRating = $scenarioRisk
            }

            $result = [PSCustomObject]@{
                Name = $scenario.Name
                Prop = [PSCustomObject]@{
                    Gap      = "No enforced policy provides a strong control (MFA, block, compliant device, or authentication strength)"
                    Scope    = $scopeLabel
                    Coverage = $(If ($errorCount -eq 0) {
                            "$($evaluatedCount) of $($totalUserCount) sampled user(s) evaluated"
                        }
                        Else {
                            "$($evaluatedCount) of $($totalUserCount) sampled user(s) evaluated; $($errorCount) evaluate call(s) failed and are excluded from the severity calculation"
                        })
                    Severity = $scenarioRisk
                }
            }

            $results.Add($result)
        }

        $gapCount = $results.Count
        $finding.AffectedObjects = $results

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        # Handle 403 (insufficient license or permissions) and 404 (endpoint unavailable) from the evaluate endpoint.
        $statusCode = $null
        if ($null -ne $_.Exception.Response) {
            Try { $statusCode = [int]$_.Exception.Response.StatusCode } Catch {}
        }

        Write-Warning "Error message: $_"
        $message           = $_.ToString()
        $exception         = $_.Exception
        $strace            = $_.ScriptStackTrace
        $failingline       = $_.InvocationInfo.Line
        $positionmsg       = $_.InvocationInfo.PositionMessage
        $pscommandpath     = $_.InvocationInfo.PSCommandPath
        $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname        = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

return Inspect-CAWhatIfGapAnalysis
