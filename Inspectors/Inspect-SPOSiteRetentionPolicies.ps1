$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Resolve-RetentionLocationValue {
    Param($Location)

    Foreach ($entry in @($Location)) {
        If ($null -eq $entry) { Continue }

        If ($entry -is [string]) {
            If (-not [string]::IsNullOrWhiteSpace($entry)) { $entry }
            Continue
        }

        $value = $null
        Foreach ($prop in 'Name', 'DisplayName', 'Url', 'Identity') {
            If ($null -ne $entry.PSObject.Properties[$prop]) {
                $candidate = "$($entry.$prop)"
                If (-not [string]::IsNullOrWhiteSpace($candidate)) { $value = $candidate; Break }
            }
        }

        If ($null -eq $value) {
            $fallback = "$entry"
            If ($fallback -notmatch '^\s*@?\{') { $value = $fallback }
        }

        If (-not [string]::IsNullOrWhiteSpace($value)) { $value }
    }
}

Function Inspect-SPOSiteRetentionPolicies {
    Try {
        [string]$org = @($global:tenantDomain)
        [string]$orgName = ($org -split '\.onmicrosoft\.com')[0]
        [string]$client = @($global:appID)
        [string]$cert = (Get-MgContext).CertificateThumbprint
        Connect-PnPOnline -Url "https://$orgName-admin.sharepoint.com" -ClientId $client -Thumbprint $cert -Tenant $org | Out-Null

        $sites = Get-PnPTenantSite -IncludeOneDriveSites:$false | Where-Object {
            $_.Template -notlike "*APPCATALOG*" -and
            $_.Template -notlike "*CONTENTCTR*" -and
            $_.Url -notlike "*/portals/hub" -and
            $_.Url -notlike "*/search"
        } | Select-Object Url, Title

        $retentionPolicies = Get-RetentionCompliancePolicy -DistributionDetail | Where-Object { $_.Enabled -eq $true }

        $orgWidePolicyExclusions = [System.Collections.Generic.List[string]]::new()
        $coveredSiteUrls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $hasOrgWidePolicy = $false

        foreach ($policy in $retentionPolicies) {
            $spLocations = @(Resolve-RetentionLocationValue -Location $policy.SharePointLocation)
            $spExclusions = @(Resolve-RetentionLocationValue -Location $policy.SharePointLocationException)

            if ($spLocations.Count -eq 0) {
                continue
            }

            if ($spLocations -contains "All") {
                $hasOrgWidePolicy = $true
                foreach ($exclusion in $spExclusions) {
                    $orgWidePolicyExclusions.Add($exclusion.TrimEnd('/')) | Out-Null
                }
            }
            else {
                foreach ($url in $spLocations) {
                    $coveredSiteUrls.Add($url.TrimEnd('/')) | Out-Null
                }
            }
        }

        $uncoveredSites = [System.Collections.ArrayList]::new()

        foreach ($site in $sites) {
            $siteUrl = $site.Url.TrimEnd('/')
            $covered = $false

            if ($hasOrgWidePolicy -and ($siteUrl -notin $orgWidePolicyExclusions)) {
                $covered = $true
            }

            if (-not $covered -and $coveredSiteUrls.Contains($siteUrl)) {
                $covered = $true
            }

            if (-not $covered) {
                $result = [PSCustomObject]@{
                    Name  = $site.Title
                    Prop  = [PSCustomObject]@{
                        Url = $siteUrl
                    }
                    State = ''
                }
                $uncoveredSites.Add($result) | Out-Null
            }
        }

        $finding.AffectedObjects = $uncoveredSites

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

Return Inspect-SPOSiteRetentionPolicies
