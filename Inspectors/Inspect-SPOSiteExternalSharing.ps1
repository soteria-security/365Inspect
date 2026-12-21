$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-SPOSiteExternalSharing {
    Try {
        $tenantURL = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/sites/root").webUrl

        #$sites = Get-PnPTenantSite -Filter "URL -like '$tenantURL'" | Where-Object { $_.SharingCapability -ne "Disabled" }
        
        $sites = [System.Collections.Generic.List[Object]]::new()

        $queryUri = "/v1.0/sites"

        $query = Invoke-GraphRequest -Method GET -Uri $queryUri

        if ($null -ne $query.Value) { $sites.AddRange($query.Value) }

        while ($null -ne $query.'@odata.nextLink') {
            $query = Invoke-GraphRequest -Method GET -Uri $query.'@odata.nextLink'
            if ($null -ne $query.Value) { $sites.AddRange($query.Value) }
        }

        $messages = [System.Collections.Generic.List[Object]]::new()

        $templates = @(
            "POINTPUBLISHINGHUB#0",
            "APPCATALOG#0",
            "REDIRECTSITE#0",
            "SRCHCEN#0",
            "SPSMSITEHOST#0",
            "EDISC#0",
            "STS#-1"
        )
            
        $filter = "Template -ne '$($templates[0])'"
        ForEach ($template in $templates[1..$templates.length]) {
            $filter += "-and Template -ne '$template'"
        }

        Foreach ($site in $sites.webUrl) {            
            $errorMark = $Error.Count
            Try {
                $WarningPreference = 'SilentlyContinue'
                $site = Get-PnPTenantSite -Identity $site | Where-Object { $_.SharingCapability -ne 'Disabled' -and $filter }
            }
            Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                Continue
            }

            # Get-PnPTenantSite results filtered out by the Where-Object above (sharing
            # disabled) leave $site null - skip them instead of emitting an empty row.
            If ($null -eq $site) {
                Continue
            }

            $sharing_capability = $site.SharingCapability
            
            If ($sharing_capability -eq "ExternalUserAndGuestSharing") {
                $sharing_capability = "ExternalUserAndGuestSharing (Anyone)"
            }
            elseif ($sharing_capability -eq "ExternalUserSharingOnly") {
                $sharing_capability = "ExternalUserSharingOnly (New and Existing Guests)"
            }
            elseif ($sharing_capability -eq "ExistingExternalUserSharingOnly") {
                $sharing_capability = "ExistingExternalUserSharingOnly (Existing Guests)"
            }
            
            $message = [PSCustomObject]@{
                Name  = $site.Title
                Prop  = [PSCustomObject]@{
                    Url               = $site.Url
                    SharingCapability = $sharing_capability
                }
                State = ''
            }

            $messages.Add($message)
        }

        $finding.AffectedObjects = $messages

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

return Inspect-SPOSiteExternalSharing
