$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-SharepointAuthoritativeSites {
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
        $authoritativeSites = $null
        Try {
            $authoritativeSites = @(Get-SPOSite -Limit All -ErrorAction Stop | Where-Object { $_.IsAuthoritative -eq $true })
        } Catch {
            Try {
                $allSites = Get-PnPTenantSite -ErrorAction Stop
                $authoritativeSites = @($allSites | Where-Object { $_.IsAuthoritative -eq $true })
            } Catch { Return $null }
        }

        if ($null -ne $authoritativeSites -and $authoritativeSites.Count -gt 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $rows.Add([PSCustomObject]@{
            Name  = "Authoritative Sites Configuration"
            Prop  = [PSCustomObject]@{
                'AuthoritativeSitesConfigured' = '0'
                'CopilotImpact'               = 'Copilot Chat draws from all sites with equal weight; may surface low-authority content'
                'SearchImpact'                = 'SharePoint search relevance not boosted for organizational reference sites'
                'Cmdlet'                      = "Set-SPOSite -Identity <url> -IsAuthoritative `$true"
                'Action'                      = 'Designate high-authority internal sites (intranet, policy, KB) as authoritative'
            }
            State = ''
        })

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

Return Inspect-SharepointAuthoritativeSites
