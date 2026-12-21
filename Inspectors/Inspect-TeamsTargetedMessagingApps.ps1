$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-TeamsTargetedMessagingApps {
    Try {
        # No specific license gate beyond Teams itself. Bail if the cmdlet isn't available.
        $policies = $null
        Try {
            $policies = Get-CsTeamsAppPermissionPolicy -ErrorAction Stop
        }
        Catch {
            # MicrosoftTeams module not connected in this session.
            Return $null
        }

        if ($null -eq $policies -or @($policies).Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()

        foreach ($pol in $policies) {
            $issues = [System.Collections.Generic.List[String]]::new()

            # Policy permissive when the catalog disposition is AllowAllApps / BlockedAppList (broad permit)
            # for any of: GlobalCatalogAppsType (third-party), PrivateCatalogAppsType (custom),
            # DefaultCatalogAppsType (Microsoft-published apps). DefaultCatalogAppsType is the documented
            # property name (Set-CsTeamsAppPermissionPolicy); older module builds exposed it as
            # MicrosoftCatalogAppsType, so read it defensively.
            $thirdPartyDisposition = "$($pol.GlobalCatalogAppsType)"
            $privateDisposition = "$($pol.PrivateCatalogAppsType)"
            $msDisposition = if ($pol.PSObject.Properties.Name -contains 'DefaultCatalogAppsType') { "$($pol.DefaultCatalogAppsType)" } else { "$($pol.MicrosoftCatalogAppsType)" }

            # AllowAllApps / BlockedAppList both indicate broad permit.
            if ($thirdPartyDisposition -eq 'AllowAllApps' -or $thirdPartyDisposition -eq 'BlockedAppList') {
                $issues.Add("GlobalCatalogAppsType = $thirdPartyDisposition (third-party apps allowed broadly)")
            }
            if ($privateDisposition -eq 'AllowAllApps' -or $privateDisposition -eq 'BlockedAppList') {
                $issues.Add("PrivateCatalogAppsType = $privateDisposition (custom apps allowed broadly)")
            }
            if ($msDisposition -eq 'AllowAllApps' -or $msDisposition -eq 'BlockedAppList') {
                $issues.Add("DefaultCatalogAppsType = $msDisposition (Microsoft-published apps, including newly published apps, allowed broadly)")
            }

            if ($issues.Count -eq 0) { continue }

            # Only the Global policy applies to all users by default. Per-policy named overrides are intentional.
            $isGlobal = ($pol.Identity -eq 'Global' -or $pol.Identity -eq 'Tag:Global')

            $rows.Add([PSCustomObject]@{
                    Name  = "Teams App Permission Policy: $($pol.Identity)"
                    Prop  = [PSCustomObject]@{
                        'PolicyIdentity'         = [string]$pol.Identity
                        'IsGlobal'               = if ($isGlobal) { 'True' } else { 'False' }
                        'GlobalCatalogAppsType'  = if ([string]::IsNullOrEmpty($thirdPartyDisposition)) { 'Not Set' } else { $thirdPartyDisposition }
                        'PrivateCatalogAppsType' = if ([string]::IsNullOrEmpty($privateDisposition)) { 'Not Set' } else { $privateDisposition }
                        'DefaultCatalogAppsType' = if ([string]::IsNullOrEmpty($msDisposition)) { 'Not Set' } else { [string]$msDisposition }
                        'Findings'               = ($issues -join '; ')
                        'Recommendation'         = 'Switch this policy from AllowAllApps / BlockedAppList to AllowedAppList and explicitly enumerate sanctioned apps.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $globalAffected = $rows | Where-Object { $_.Prop.IsGlobal -eq 'True' }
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

Return Inspect-TeamsTargetedMessagingApps
