$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-TeamsMessagingSecurityPolicy {
    Try {
        # License gate: Defender for Office 365 P2 (E5 Security) for Teams ZAP / SafeLinks for Teams.
        $skus = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/subscribedSkus").Value
        $mdoP2Plans = @('THREAT_INTELLIGENCE', 'ATP_ENTERPRISE', 'ATP_ENTERPRISE_GOV', 'M365_DEFENDER_OFFICE')
        $mdoSkuParts = @('THREAT_INTELLIGENCE', 'M365_SECURITY_E5', 'SPE_E5', 'M365_E5', 'M365_E5_USGOV_GCCHIGH', 'IDENTITY_THREAT_PROTECTION')
        $hasMdoP2 = $false
        foreach ($sku in $skus) {
            if ($mdoSkuParts -contains $sku.skuPartNumber) { $hasMdoP2 = $true; break }
            foreach ($plan in $sku.servicePlans) {
                if ($mdoP2Plans -contains $plan.servicePlanName -and $plan.provisioningStatus -eq 'Success') {
                    $hasMdoP2 = $true; break
                }
            }
            if ($hasMdoP2) { break }
        }
        if (-not $hasMdoP2) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()

        # Check 1: Safe Links for Teams enabled across SafeLinks policies.
        Try {
            $slPolicies = Get-SafeLinksPolicy -ErrorAction Stop
            foreach ($pol in $slPolicies) {
                if ($pol.EnableSafeLinksForTeams -eq $false) {
                    $rows.Add([PSCustomObject]@{
                            Name  = "Safe Links Policy: $($pol.Name)"
                            Prop  = [PSCustomObject]@{
                                'PolicyType'              = 'SafeLinksPolicy'
                                'EnableSafeLinksForTeams' = 'False'
                                'Recommendation'          = 'Run Set-SafeLinksPolicy -Identity ''<policy>'' -EnableSafeLinksForTeams $true to extend URL detonation to Teams chat.'
                            }
                            State = ''
                        })
                }
            }
        }
        Catch {
            # SafeLinks cmdlet unavailable in this session — skip silently.
        }

        # Check 2: Teams messaging policies — third-party storage allowed, file sharing unrestricted.
        Try {
            $tmPolicies = Get-CsTeamsMessagingPolicy -ErrorAction Stop
            foreach ($pol in $tmPolicies) {
                $issues = [System.Collections.Generic.List[String]]::new()

                # AllowUserDeleteMessage / EditMessage are operational, not security — skip.
                # Focus on file-sharing and URL preview risk surface.
                if ($pol.AllowSharepointBox -eq $false -or $pol.AllowOwnedFiles -eq $false) {
                    # Not concerning — restrictive
                } else {
                    # File sharing with broad providers enabled — flag if third-party providers also allowed.
                }

                $thirdPartyAllowed = $false
                foreach ($prop in 'AllowBox', 'AllowDropbox', 'AllowGoogleDrive', 'AllowShareFile', 'AllowEgnyte') {
                    if ($pol.$prop -eq $true) { $thirdPartyAllowed = $true; $issues.Add("$prop = True") }
                }

                if ($pol.AllowUrlPreviews -eq $true -and $pol.AllowFullChatPermissionsForGuests -eq $true) {
                    $issues.Add('AllowUrlPreviews + AllowFullChatPermissionsForGuests both true (guest URL preview attack surface)')
                }

                if ($issues.Count -eq 0) { continue }

                $rows.Add([PSCustomObject]@{
                        Name  = "Teams Messaging Policy: $($pol.Identity)"
                        Prop  = [PSCustomObject]@{
                            'PolicyType'        = 'CsTeamsMessagingPolicy'
                            'ThirdPartyStorage' = if ($thirdPartyAllowed) { 'Enabled' } else { 'Disabled' }
                            'Findings'          = ($issues -join '; ')
                            'Recommendation'    = 'Disable third-party storage providers in this Teams messaging policy unless required, and validate guest-URL-preview combination.'
                        }
                        State = ''
                    })
            }
        }
        Catch {
            # MicrosoftTeams cmdlet unavailable in this session — skip silently.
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

Return Inspect-TeamsMessagingSecurityPolicy
