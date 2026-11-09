$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-SPOSiteAdmins {
    [string]$organization = "$(@($global:tenantDomain))"
    [string]$clientID = (Get-MgContext).ClientId
    [string]$thumbprint = (Get-MgContext).CertificateThumbprint
    Connect-PnPOnline -Url "https://$(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))-admin.sharepoint.com" -ClientId $clientID -Thumbprint $thumbprint -Tenant $organization | Out-Null

    Try {
        $Sites = (Get-PnPTenantSite -Filter "Url -notlike '*-my.sharepoint.com/'" | Where-Object { $_.Url -notmatch 'sharepoint\.com(/)?$' })

        $spoPermissions = [System.Collections.ArrayList]::new()

        Foreach ($site in $Sites) {
            Try {
                Connect-PnPOnline -Url $site.Url -ClientId $clientID -Thumbprint $thumbprint -Tenant $organization

                $siteAdmins = Get-PnPSiteCollectionAdmin | Where-Object { $_.Title -ne $site.Title }

                $results = [System.Collections.ArrayList]::new()

                Foreach ($admin in $siteAdmins) {
                    $result = [PSCustomObject]@{
                        Name  = $site.Title
                        Prop  = [PSCustomObject]@{
                            Url         = $site.Url
                            DisplayName = $admin.Title
                            LoginName   = $admin.Email
                            IsSiteAdmin = $admin.IsSiteAdmin
                        }
                        State = ''
                    }

                    $results.Add($result) | Out-Null
                }

                $spoPermissions.AddRange($results) | Out-Null
            }
            Catch {
                $exception = $_.Exception
                If ($exception -like "*Access Denied*") {
                    Write-Warning "Access denied to $($site.Url)"
                }
                Else {
                    $_.Exception.Message
                }
            }
        }

        $spoPermissions | Select-Object Name, @{n = 'Site URL'; e = { $_.Prop.Url } }, @{n = 'Admin Display Name'; e = { $_.Prop.DisplayName } }, @{n = 'Admin Login Name'; e = { $_.Prop.LoginName } }, @{n = 'Is Site Admin'; e = { $_.Prop.IsSiteAdmin } } | Export-Excel -Path (Join-Path $path 'SharePoint_Site_Admins.xlsx') -AutoSize -AutoFilter -TableStyle Medium16

        $finding.AffectedObjects = $spoPermissions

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

return Inspect-SPOSiteAdmins
