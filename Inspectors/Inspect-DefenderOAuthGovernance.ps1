$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-DefenderOAuthGovernance {
    Try {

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

        # SOTERIA-VERIFIED 2026-10-20: the licence note resolves through the shared rule table so
        # this inspector and the gate agree on what counts as held. The a la carte App Governance
        # service plan stays as an extra signal the table does not model.
        $licensed = (Test-LicenseRequirement -Requirement 'Microsoft Defender for Cloud Apps' -Catalog @(Get-TenantLicenseCatalogCached)) -or ($detectedPlans.Count -gt 0)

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
        $errorMark = $Error.Count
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
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        if ($null -ne $secureScore) {
            $controlProfiles = [System.Collections.Generic.List[Object]]::new()
            $errorMark2 = $Error.Count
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
                Write-Warning "Inspect-DefenderOAuthGovernance: Invoke-GraphRequest failed - $($_.Exception.Message)"
                Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
            }

            $profilesById = @{}
            foreach ($p in $controlProfiles) { $profilesById[$p.id] = $p }

            foreach ($cs in $secureScore.controlScores) {
                $controlId = $cs.controlName
                $profile = $profilesById[$controlId]

                $title = if ($null -ne $profile) { $profile.title } else { $controlId }
                $category = if ($null -ne $profile) { $profile.controlCategory } else { '' }

                # SOTERIA-VERIFIED 2026-10-20: relevance is decided by the control title alone. The
                # previous condition accepted any control in the 'Apps' or 'Application' Secure
                # Score category, and that category is a broad bucket: on a live tenant it admitted
                # 17 controls covering Teams anonymous meeting join, presenter policy, Customer
                # Lockbox, and spam and phishing thresholds, and NONE of the 17 matched an OAuth
                # title pattern. Those are real recommendations but they are not OAuth governance,
                # and carrying them here put them under an MDCA licence gate that suppressed them.
                # This inspector now reports nothing on a tenant with no OAuth-specific gaps, which
                # is the correct answer rather than an empty one.
                $matchesOauth = $false
                foreach ($pattern in $oauthRecommendationPatterns) {
                    if ($title -match $pattern) { $matchesOauth = $true; break }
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
                            'ImplementationState' = if ([string]::IsNullOrWhiteSpace($cs.implementationStatus)) { 'Unknown' } else { $cs.implementationStatus }
                            'Recommendation'      = if ($null -ne $profile -and $null -ne $profile.actionUrl) { $profile.actionUrl } else { 'Review in Secure Score portal: https://security.microsoft.com/securescore' }
                        }
                        State = ''
                    })
            }
        }

        # 3. Active OAuth-related Defender alerts.
        $alerts = [System.Collections.Generic.List[Object]]::new()
        $errorMark3 = $Error.Count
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
            While ($Error.Count -gt $errorMark3) { $Error.RemoveAt(0) }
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
            $hasAlert = $rows | Where-Object { $_.Name -like 'Defender Alert -*' }
            $hasScoreGap = $rows | Where-Object { $_.Name -like 'Secure Score -*' }

            $discriminator = if ($hasAlert) { 'ActiveAlerts' }
                elseif ($hasScoreGap) { 'SecureScoreGaps' }
                else { 'Unlicensed' }
            $finding.AffectedObjects = $rows
            If ($discriminator -eq 'Unlicensed') { Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Defender for Cloud Apps'; Return $finding }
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

Return Inspect-DefenderOAuthGovernance
