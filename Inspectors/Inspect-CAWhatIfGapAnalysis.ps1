$ErrorActionPreference = "Stop"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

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
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If (-not ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*")) {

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
        $scenarios = @(
            @{
                Name     = "Legacy Auth: Exchange ActiveSync (EAS)"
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

        foreach ($scenario in $scenarios) {
            $scenarioGapCounts[$scenario.Name]  = 0
            $scenarioGapUPNs[$scenario.Name]    = [System.Collections.Generic.List[Object]]::new()
        }

        $totalUserCount = ($sampleUsers | Measure-Object).Count

        foreach ($user in $sampleUsers) {
            foreach ($scenario in $scenarios) {
                # Deep-copy the body so each iteration gets its own object (hashtables are reference types).
                $bodyObj = $scenario.Body | ConvertTo-Json -Depth 10 | ConvertFrom-Json
                $bodyObj.signInIdentity.userId = $user.id
                $bodyJson = $bodyObj | ConvertTo-Json -Depth 10 -Compress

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
                    # Per-call failures are non-fatal; log and continue so one bad call does not abort the scan.
                    Write-Warning "CA What-If eval failed for user $($user.userPrincipalName) / scenario '$($scenario.Name)': $_"
                }
            }
        }

        # Build AffectedObjects.
        $results = [System.Collections.Generic.List[Object]]::new()

        foreach ($scenario in $scenarios) {
            $gapCount = $scenarioGapCounts[$scenario.Name]
            if ($gapCount -eq 0) { continue }

            if ($gapCount -eq $totalUserCount) {
                $scopeLabel = "Systemic gap ($($totalUserCount) of $($totalUserCount) sampled users affected)"
            }
            else {
                $affectedUPNs = $scenarioGapUPNs[$scenario.Name] -join "; "
                $scopeLabel   = "Partial gap ($($gapCount) of $($totalUserCount) sampled users affected: $($affectedUPNs))"
            }

            $result = [PSCustomObject]@{
                Name = $scenario.Name
                Prop = [PSCustomObject]@{
                    Gap   = "No enforced policy provides a strong control (MFA, block, compliant device, or authentication strength)"
                    Scope = $scopeLabel
                }
            }

            $results.Add($result)
        }

        $finding.AffectedObjects = $results

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
    }
}

return Inspect-CAWhatIfGapAnalysis
