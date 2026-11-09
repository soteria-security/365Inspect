$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OneDriveSiteExternalSharing {
    Try {
        $org = @(($global:tenantDomain -split '.onmicrosoft.com')[0])
        $tenantURL = "https://$org-my.sharepoint.com"
        $sites = Get-PnPTenantSite -Filter "URL -like '$tenantURL'" -IncludeOneDriveSites | Where-Object { $_.SharingCapability -ne "Disabled" }

        $messages = [System.Collections.Generic.List[Object]]::new()

        Foreach ($site in $sites) {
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
                Name  = ($site.Title -split "personal/")[1]
                Prop  = [PSCustomObject]@{
                    Url               = $site.Url
                    SharingCapability = $sharing_capability
                }
                State = ''
            }

            $messages.Add($message)
        }

        $messages | Export-Csv -Path (Join-Path @($out_path) 'OneDrive_Sharing_Per-User.csv') -NoTypeInformation

        $finding.AffectedObjects = $messages

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
    }
}

return Inspect-OneDriveSiteExternalSharing
