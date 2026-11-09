$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-DefenderOAuthGovernance {
    Try {
        # SKU service-plan / SKU part numbers covering MDA and Defender XDR Security tiers.
        # Names match the `skuPartNumber` field returned by /subscribedSkus.
        $oauthGovernanceSkus = @(
            'MICROSOFT_CLOUD_APP_SECURITY',
            'IDENTITY_THREAT_PROTECTION',
            'M365_SECURITY_E5',
            'SPE_E5',
            'M365_E5',
            'M365_E5_USGOV_GCCHIGH',
            'EMSPREMIUM',
            'EMS_E5'
        )

        # Title patterns identifying OAuth-relevant Secure Score recommendations.
        $oauthRecommendationPatterns = @(
            'OAuth',
            'application consent',
            'admin consent',
            'risky app',
            'verified publisher',
            'application registration',
            'consent for risky',
            'app consent',
            'enterprise application',
            'service principal'
        )

        $rows = [System.Collections.Generic.List[Object]]::new()

        # 1. Licensing entitlement.
        $skus = [System.Collections.Generic.List[Object]]::new()
        Try {
            $skuQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/subscribedSkus")
        }
        Catch {
            If ($_.Exception.Message -match "(429)") {
                Start-Sleep -Seconds 5
                $skuQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/subscribedSkus")
            }
            Else {
                Throw
            }
        }
        if ($null -ne $skuQuery.Value) { $skus.AddRange($skuQuery.Value) }
        while ($null -ne $skuQuery.'@odata.nextlink') {
            $skuQuery = (Invoke-GraphRequest -Method GET -Uri "$($skuQuery.'@odata.nextlink')")
            if ($null -ne $skuQuery.Value) { $skus.AddRange($skuQuery.Value) }
        }

        $detectedSkus = @($skus | Where-Object { $oauthGovernanceSkus -contains $_.skuPartNumber } | Select-Object -ExpandProperty skuPartNumber)

        # Service-plan-level check catches a la carte App Governance attached to non-listed parent SKUs.
        $appGovernancePlanId = '0a5f63c0-b750-4f38-a71c-4fc0d58b89e2'
        $appGovernancePlanName = 'MICROSOFT_DEFENDER_APP_GOVERNANCE'
        $detectedPlans = [System.Collections.Generic.List[String]]::new()
        foreach ($sku in $skus) {
            foreach ($plan in $sku.servicePlans) {
                if (($plan.servicePlanId -eq $appGovernancePlanId -or $plan.servicePlanName -eq $appGovernancePlanName) -and $plan.provisioningStatus -eq 'Success') {
                    $entry = "$($plan.servicePlanName) (via $($sku.skuPartNumber))"
                    if (-not $detectedPlans.Contains($entry)) { $detectedPlans.Add($entry) }
                }
            }
        }

        $licensed = ($detectedSkus.Count -gt 0) -or ($detectedPlans.Count -gt 0)

        if (-not $licensed) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Licensing - Defender for Cloud Apps OAuth Governance'
                    Prop  = [PSCustomObject]@{
                        'Status'         = 'Unlicensed'
                        'DetectedSKUs'   = 'None'
                        'Recommendation' = 'Acquire Microsoft Defender for Cloud Apps (standalone) or Microsoft 365 E5 Security to enable App Governance and OAuth anomaly detection.'
                    }
                    State = ''
                })
        }

        # 2. Secure Score gaps (OAuth-relevant).
        $secureScore = $null
        Try {
            $scoreResponse = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/security/secureScores?`$top=1"
            $secureScore = $scoreResponse.Value | Select-Object -First 1
        }
        Catch {
            # Most likely insufficient scope (SecurityActions.Read.All); record advisory and continue.
            $rows.Add([PSCustomObject]@{
                    Name  = 'Secure Score - Unable to Retrieve'
                    Prop  = [PSCustomObject]@{
                        'Status'         = 'Error'
                        'Detail'         = "Could not retrieve secureScores: $($_.Exception.Message)"
                        'Recommendation' = 'Confirm SecurityEvents.Read.All / SecurityActions.Read.All scope is granted to the inspector identity, then re-run.'
                    }
                    State = ''
                })
        }

        if ($null -ne $secureScore) {
            $controlProfiles = [System.Collections.Generic.List[Object]]::new()
            Try {
                $profileQuery = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/security/secureScoreControlProfiles")
                if ($null -ne $profileQuery.Value) { $controlProfiles.AddRange($profileQuery.Value) }
                while ($null -ne $profileQuery.'@odata.nextlink') {
                    $profileQuery = (Invoke-GraphRequest -Method GET -Uri "$($profileQuery.'@odata.nextlink')")
                    if ($null -ne $profileQuery.Value) { $controlProfiles.AddRange($profileQuery.Value) }
                }
            }
            Catch {
                # Continue without profile metadata; we'll fall back to controlScores alone.
            }

            $profilesById = @{}
            foreach ($p in $controlProfiles) { $profilesById[$p.id] = $p }

            foreach ($cs in $secureScore.controlScores) {
                $controlId = $cs.controlName
                $profile = $profilesById[$controlId]

                $title = if ($null -ne $profile) { $profile.title } else { $controlId }
                $category = if ($null -ne $profile) { $profile.controlCategory } else { '' }

                $matchesOauth = ($category -eq 'Apps') -or ($category -eq 'Application')
                if (-not $matchesOauth) {
                    foreach ($pattern in $oauthRecommendationPatterns) {
                        if ($title -match $pattern) { $matchesOauth = $true; break }
                    }
                }
                if (-not $matchesOauth) { continue }

                $score = if ($null -ne $cs.score) { [double]$cs.score } else { 0.0 }
                $maxScore = if ($null -ne $profile -and $null -ne $profile.maxScore) { [double]$profile.maxScore } else { 0.0 }

                if ($maxScore -gt 0 -and $score -ge $maxScore) { continue }

                $rows.Add([PSCustomObject]@{
                        Name  = "Secure Score - $title"
                        Prop  = [PSCustomObject]@{
                            'ControlId'           = $controlId
                            'Category'            = if ([string]::IsNullOrEmpty($category)) { 'Unknown' } else { $category }
                            'CurrentScore'        = $score
                            'MaxScore'            = if ($maxScore -gt 0) { $maxScore } else { 'Unknown' }
                            'ImplementationState' = if ($null -ne $cs.implementationStatus) { $cs.implementationStatus } else { 'Unknown' }
                            'Recommendation'      = if ($null -ne $profile -and $null -ne $profile.actionUrl) { $profile.actionUrl } else { 'Review in Secure Score portal: https://security.microsoft.com/securescore' }
                        }
                        State = ''
                    })
            }
        }

        # 3. Active OAuth-related Defender alerts.
        $alerts = [System.Collections.Generic.List[Object]]::new()
        Try {
            $alertUri = "https://$($global:graphURI)/beta/security/alerts_v2?`$filter=status ne 'resolved'&`$top=200"
            $alertQuery = Invoke-GraphRequest -Method GET -Uri $alertUri
            if ($null -ne $alertQuery.Value) { $alerts.AddRange($alertQuery.Value) }
            while ($null -ne $alertQuery.'@odata.nextlink') {
                $alertQuery = Invoke-GraphRequest -Method GET -Uri "$($alertQuery.'@odata.nextlink')"
                if ($null -ne $alertQuery.Value) { $alerts.AddRange($alertQuery.Value) }
            }
        }
        Catch {
            # Most likely insufficient scope on app-only auth, or the v2 endpoint is
            # unavailable in the tenant's region. Surface as advisory rather than fail.
            $rows.Add([PSCustomObject]@{
                    Name  = 'Defender Alerts - Unable to Retrieve'
                    Prop  = [PSCustomObject]@{
                        'Status'         = 'Error'
                        'Detail'         = "Could not retrieve security/alerts_v2: $($_.Exception.Message)"
                        'Recommendation' = 'Confirm SecurityAlert.Read.All scope is granted to the inspector identity, then re-run.'
                    }
                    State = ''
                })
        }

        $oauthAlertPattern = 'OAuth|application|consent|app registration|enterprise app|service principal'
        foreach ($alert in $alerts) {
            $title = "$($alert.title)"
            $description = "$($alert.description)"
            if ($title -notmatch $oauthAlertPattern -and $description -notmatch $oauthAlertPattern) { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = "Defender Alert - $title"
                    Prop  = [PSCustomObject]@{
                        'AlertId'        = $alert.id
                        'Severity'       = $alert.severity
                        'Status'         = $alert.status
                        'Categories'     = ($alert.categories -join ', ')
                        'FirstActivity'  = $alert.firstActivityDateTime
                        'LastActivity'   = $alert.lastActivityDateTime
                        'Recommendation' = "Triage in Defender XDR: https://security.microsoft.com/alerts/$($alert.id)"
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-DefenderOAuthGovernance
