$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SharepointCopilotSiteAISettings {
    Try {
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
            Try {
                $restrictSearch = $site.RestrictContentOrgWideSearch
            } Catch { }

            $sensitivityLabel = $null
            Try {
                $sensitivityLabel = $site.SensitivityLabel
            } Catch { }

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

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

Return Inspect-SharepointCopilotSiteAISettings
