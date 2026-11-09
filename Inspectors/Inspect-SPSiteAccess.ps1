$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-SPSiteAccess {
    Try {
        $Sites = (Get-PnPTenantSite)

        $sitePermissions = [System.Collections.ArrayList]::new()

        [string]$client = @($global:appID)
        [string]$cert = (Get-MgContext).CertificateThumbprint
        [string]$org = @($global:tenantDomain)

        Foreach ($site in $Sites) {
            Try {
                Connect-PnPOnline -Url $site.Url  -ClientId $client -Thumbprint $cert -Tenant $org

                $results = [System.Collections.ArrayList]::new()
                $siteMembers = Get-PnPUser -WithRightsAssigned | Select-Object Email, IsSiteAdmin, Title, PrincipalType

                Foreach ($member in $siteMembers) {
                    $result = [PSCustomObject]@{
                        Name  = $site.Title
                        Prop  = [PSCustomObject]@{
                            User              = $member.Title
                            SiteAdmin         = $member.IsSiteAdmin
                            UserPrincipalName = $member.Email
                            PrincipalType     = $member.PrincipalType
                        }
                        State = ''
                    }

                    $results.Add($result) | Out-Null
                }

                $sitePermissions.AddRange($results) | Out-Null
            }
            Catch {
                $exception = $_.Exception
                If ($exception -like "*(403) Forbidden*") {
                }
            }
        }

        $sitePermissions | Select-Object Name, @{n = 'User'; e = { $_.Prop.User } }, @{n = 'Site Admin'; e = { $_.Prop.SiteAdmin } }, @{n = 'User Principal Name'; e = { $_.Prop.UserPrincipalName } }, @{n = 'Principal Type'; e = { $_.Prop.PrincipalType } } | Export-Excel -Path (Join-Path $path 'SharePoint_Site_Access.xlsx') -AutoSize -AutoFilter -TableStyle Medium16

        $finding.AffectedObjects = $sitePermissions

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

return Inspect-SPSiteAccess
