$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-OneDriveSiteAdmins {
    [string]$organization = "$(@($global:tenantDomain))"
    [string]$clientID = (Get-MgContext).ClientId
    [string]$thumbprint = (Get-MgContext).CertificateThumbprint
    Connect-PnPOnline -Url "https://$(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))-admin.sharepoint.com" -ClientId $clientID -Thumbprint $thumbprint -Tenant $organization | Out-Null

    Try {
        $onedriveSites = (Get-PnPTenantSite -IncludeOneDriveSites:$true -Filter "Url -like '*-my.sharepoint.com/personal/*'")

        $onedrivePermissions = [System.Collections.Generic.List[Object]]::new()

        Foreach ($site in $onedriveSites) {
            $errorMark = $Error.Count
            Try {
                #Connect-PnPOnline -Url $site.Url -Interactive
                Connect-PnPOnline -Url $site.Url -ClientId $clientID -Thumbprint $thumbprint -Tenant $organization

                $siteAdmins = Get-PnPSiteCollectionAdmin | Where-Object { $_.Title -ne $site.Title }

                $results = [System.Collections.Generic.List[Object]]::new()

                Foreach ($admin in $siteAdmins) {
                    $result = [PSCustomObject]@{
                        Name  = $admin.Title
                        Prop  = [PSCustomObject]@{
                            LoginName     = $admin.Email
                            IsSiteAdmin   = $admin.IsSiteAdmin
                            OneDriveOwner = $site.Title
                            Url           = $site.Url
                        }
                        State = ''
                    }

                    $results.Add($result)
                }

                if ($results.Count -gt 0) { $onedrivePermissions.AddRange($results) }
            }
            Catch {
                $exception = $_.Exception
                If ($exception -like "*Access Denied*") {
                    Write-Warning "Access denied to $($site.Url)"
                }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
        }

        $finding.AffectedObjects = $onedrivePermissions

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

return Inspect-OneDriveSiteAdmins
