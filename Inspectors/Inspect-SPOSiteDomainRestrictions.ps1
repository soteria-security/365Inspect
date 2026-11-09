$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SPOSiteDomainRestrictions {
    Try {
        $org = @(($global:tenantDomain -split '.onmicrosoft.com')[0])
        $tenantURL = "https://$org.sharepoint.com"
        $sites = Get-PnPTenantSite -Filter "URL -like '$tenantURL'" | Where-Object { $_.SharingCapability -ne "Disabled" }

        $results = [System.Collections.Generic.List[Object]]::new()

        Foreach ($site in $sites) {
            If ($site.SharingCapability -ne "Disabled") {
                $result = [PSCustomObject]@{
                    Name  = $site.Title
                    Prop  = [PSCustomObject]@{
                        Url               = $site.Url
                        SharingCapability = $site.SharingCapability
                        AllowedDomainList = $site.SharingAllowedDomainList
                        BlockedDomainList = $site.SharingBlockedDomainList
                    }
                    State = ''
                }

                $results.Add($result)
            }
        }

        $finding.AffectedObjects = $results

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

return Inspect-SPOSiteDomainRestrictions
