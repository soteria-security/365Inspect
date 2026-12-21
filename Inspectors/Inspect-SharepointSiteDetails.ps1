$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

function Inspect-SharepointSiteDetails {
    Try {
        $sites = Get-PnPTenantSite | Where-Object { $_.Url -notmatch 'sharepoint\.com(/)?$' }

        $teams = Get-PnPTeamsTeam

        $allSites = [System.Collections.ArrayList]::new()

        Foreach ($site in $sites) {
            $siteInfo = [PSCustomObject]@{
                Name  = $site.Title
                Prop  = [PSCustomObject]@{
                    Url                    = $site.Url
                    Description            = if ([string]::IsNullOrWhiteSpace($site.Description)) { 'None' } else { $site.Description }
                    SharingCapability      = $null
                    SiteTemplate           = $null
                    DefaultLinkPermission  = $site.DefaultLinkPermission
                    DefaultSharingLinkType = $site.DefaultSharingLinkType
                }
                State = ''
            }

            # Site sharing capability
            If ($site.SharingCapability -eq "ExternalUserAndGuestSharing") {
                $siteInfo.Prop.SharingCapability = "ExternalUserAndGuestSharing (Anyone)"
            }
            elseif ($site.SharingCapability -eq "ExternalUserSharingOnly") {
                $siteInfo.Prop.SharingCapability = "ExternalUserSharingOnly (New and Existing Guests)"
            }
            elseif ($site.SharingCapability -eq "ExistingExternalUserSharingOnly") {
                $siteInfo.Prop.SharingCapability = "ExistingExternalUserSharingOnly (Existing Guests)"
            }
            elseif ($site.SharingCapability -eq "Disabled") {
                $siteInfo.Prop.SharingCapability = "None"
            }

            # Site template info
            If ($site.Template -eq 'GROUP#0') {
                If ($teams.GroupId -contains $site.GroupId) {
                    $siteInfo.Prop.SiteTemplate = 'Microsoft Teams'
                }
                Else {
                    $siteInfo.Prop.SiteTemplate = 'M365 Group'
                }
            }
            Else {
                If ($site.Url -match "-my.sharepoint.com") {
                    $siteInfo.Prop.SiteTemplate = "OneDrive Site"
                }
                Else {
                    $siteInfo.Prop.SiteTemplate = 'SharePoint Site'
                }
            }

            # Add site to the collection for export
            #$siteInfo | Export-Csv -Path "$($global:deliverables_path)\Export-SharepointSiteDetails.csv" -NoTypeInformation -Append

            $allSites.Add($siteInfo) | Out-Null
        }

        $objects = [System.Collections.ArrayList]::new()

        ForEach ($site in $allSites) {
            $result = [PSCustomObject]@{
                Name                   = $site.Name
                Url                    = $site.Prop.Url
                Description            = $site.Prop.Description
                SharingCapability      = $site.Prop.SharingCapability
                SiteTemplate           = $site.Prop.SiteTemplate
                DefaultLinkPermission  = $site.Prop.DefaultLinkPermission
                DefaultSharingLinkType = $site.Prop.DefaultSharingLinkType
            }
            $objects.Add($result) | Out-Null
        }

        $objects | Export-Excel -Path (Join-Path $global:deliverables_path 'Export-SharepointSiteDetails.xlsx') -AutoSize -AutoFilter -WorksheetName "SharePoint Sites" -TableName "SharePointSites" -TableStyle Medium16

        $finding.AffectedObjects = $allSites

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $_" 

        $message = $_.ToString()
        $exception = $_.Exception
        $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line
        $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath
        $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Warning $message
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

return Inspect-SharepointSiteDetails
