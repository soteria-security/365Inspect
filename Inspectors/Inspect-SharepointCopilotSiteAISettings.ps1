$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-SharepointCopilotSiteAISettings {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft 365 Copilot' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft 365 Copilot'
                        'Recommendation'  = "Acquire $('Microsoft 365 Copilot') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft 365 Copilot'
            Return $finding
        }
        $sites = $null
        Try {
            $sites = Get-SPOSite -Limit All -ErrorAction Stop
        } Catch {
            Try {
                $sites = Get-PnPTenantSite -ErrorAction Stop
            } Catch { Return $null }
        }

        if ($null -eq $sites -or @($sites).Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($site in $sites) {
            $siteUrl = if ($site.Url) { $site.Url } elseif ($site.SiteUrl) { $site.SiteUrl } else { continue }
            if ($siteUrl -match '-my\.sharepoint\.com') { continue }
            if ($siteUrl -match '/portals/|/appcatalog/|/contentTypeHub/') { continue }

            $restrictSearch = $null
            $errorMark = $Error.Count
            Try {
                $restrictSearch = $site.RestrictContentOrgWideSearch
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            $sensitivityLabel = $null
            $errorMark2 = $Error.Count
            Try {
                $sensitivityLabel = $site.SensitivityLabel
            }
            Catch {
                While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
            }

            if (-not [string]::IsNullOrEmpty($sensitivityLabel) -and $restrictSearch -ne $true) {
                $rows.Add([PSCustomObject]@{
                    Name  = $siteUrl
                    Prop  = [PSCustomObject]@{
                        'SiteUrl'                      = $siteUrl
                        'SensitivityLabel'             = $sensitivityLabel
                        'RestrictContentOrgWideSearch' = if ($null -eq $restrictSearch) { 'Not Set' } else { [string]$restrictSearch }
                        'CopilotRisk'                  = 'Site has sensitivity label but Copilot/search restriction not confirmed'
                        'Action'                       = 'Review Site AI settings or apply RestrictContentOrgWideSearch for sensitive sites'
                    }
                    State = ''
                })
            }
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects).Count -gt 0) { Return $finding }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-SharepointCopilotSiteAISettings
