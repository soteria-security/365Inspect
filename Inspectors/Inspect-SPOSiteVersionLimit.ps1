$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-SPOSiteVersionLimit {
    Try {
        [string]$organization = "$(@($global:tenantDomain))"
        [string]$clientID = (Get-MgContext).ClientId
        [string]$thumbprint = (Get-MgContext).CertificateThumbprint
        Connect-PnPOnline -Url "https://$(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))-admin.sharepoint.com" -ClientId $clientID -Thumbprint $thumbprint -Tenant $organization | Out-Null

        $spSites = (Get-PnPTenantSite)

        $results = [System.Collections.Generic.List[Object]]::new()

        Foreach ($site in $spSites) {
            Connect-PnPOnline -Url $site.Url -ClientId $clientID -Thumbprint $thumbprint -Tenant $organization

            $SystemLibraries = @("Form Templates", "Pages", "Preservation Hold Library", "Site Assets", "Site Pages", "Images", "Site Collection Documents", "Site Collection Images", "Style Library")

            $Lists = Get-PnPList -Includes BaseType, Hidden, EnableVersioning

            $DocumentLibraries = $Lists | Where-Object { (($_.BaseType -eq "DocumentLibrary") -or ($_.BaseType -eq "GenericList")) -and $_.Hidden -eq $False -and $_.Title -notin $SystemLibraries }

            Foreach ($library in $DocumentLibraries) {
                If (-not $library.EnableVersioning) {
                    $results.Add([PSCustomObject]@{
                            Name  = $site.title
                            Prop  = [PSCustomObject]@{
                                Library      = $library.Title
                                Type         = $library.BaseType
                                Versioning   = 'Disabled'
                                VersionLimit = 'Not applicable'
                            }
                            State = ''
                        })
                    Continue
                }

                $versions = $library.MajorVersionLimit
                If ($versions -lt 500) {
                    $result = [PSCustomObject]@{
                        Name  = $site.title
                        Prop  = [PSCustomObject]@{
                            Library      = $library.Title
                            Type         = $library.BaseType
                            Versioning   = 'Enabled'
                            VersionLimit = $versions
                        }
                        State = ''
                    }

                    $results.Add($result)
                }
            }
        }

        If ($results) {
            $finding.AffectedObjects = $results
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            $discriminator = If (@($results | Where-Object { $_.Prop.Versioning -eq 'Disabled' }).Count -gt 0) { 'VersioningDisabled' } Else { 'VersionLimitReduced' }
            If ($discriminator -in @('VersionLimitReduced')) { Return $null }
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

return Inspect-SPOSiteVersionLimit
