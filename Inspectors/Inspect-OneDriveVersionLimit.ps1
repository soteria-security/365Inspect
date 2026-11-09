$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OneDriveVersionLimit {
    Try {
        [string]$organization = "$(@($global:tenantDomain))"
        [string]$clientID = (Get-MgContext).ClientId
        [string]$thumbprint = (Get-MgContext).CertificateThumbprint
        Connect-PnPOnline -Url "https://$(@(($global:tenantDomain -split '.onmicrosoft.com')[0]))-admin.sharepoint.com" -ClientId $clientID -Thumbprint $thumbprint -Tenant $organization | Out-Null

        $spSites = (Get-PnPTenantSite -IncludeOneDriveSites | Where-Object { $_.url -like "*-my.sharepoint.com/personal/*" -and $_.LockState -eq "Unlock" })

        # Pre-filter: drop OneDrives whose owner is deleted, disabled, or unlicensed.
        # Those sites return 403 Forbidden on access; resolving owner state from one bulk
        # Graph /users pull avoids a failed Connect-PnPOnline per orphaned site (the slow
        # part) and the associated warning noise. Match is by forward-encoding each active
        # owner's UPN the way SharePoint builds the /personal/ path (@ and . -> _).
        $graphBase = if ($global:graphURI) { $global:graphURI } else { 'graph.microsoft.com' }
        $activeOwners = @{}
        $usersUri = "https://$graphBase/v1.0/users?`$select=userPrincipalName,accountEnabled,assignedLicenses&`$top=999"
        do {
            $userResp = Invoke-MgGraphRequest -Method GET -Uri $usersUri -ErrorAction Stop
            foreach ($u in $userResp.value) {
                if ($u.accountEnabled -eq $true -and $u.assignedLicenses.Count -gt 0) {
                    $activeOwners[($u.userPrincipalName.ToLower() -replace '[^a-z0-9-]', '_')] = $true
                }
            }
            $usersUri = $userResp.'@odata.nextLink'
        } while ($usersUri)

        $spSites = $spSites | Where-Object {
            $activeOwners.ContainsKey((($_.Url -split '/personal/')[1]).TrimEnd('/').ToLower())
        }

        $results = [System.Collections.Generic.List[Object]]::new()

        Foreach ($site in $spSites) {
            $SystemLibraries = @("Form Templates", "Pages", "Preservation Hold Library", "Site Assets", "Site Pages", "Images", "Site Collection Documents", "Site Collection Images", "Style Library")

            $errorMark = $Error.Count
            Try {
                Connect-PnPOnline -Url $site.Url -ClientId $clientID -Thumbprint $thumbprint -Tenant $organization | Out-Null

                $errorMark = $Error.Count
                Try {
                    $Lists = Get-PnPList -Includes BaseType, Hidden, EnableVersioning
                }
                Catch {
                    $exception = $_.Exception
                    Write-Warning "Error message: $($_.Exception.Message)"
                    If ($exception.Message -like "*Unexpected response from the server. The content type of the response is `"`". The status code is `"Forbidden`"*") {
                        While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                        Continue
                    }
                    Else {
                        $message = "Error retrieving lists for site: $($site.Url)" + $_.ToString()
                        $strace = $_.ScriptStackTrace
                        $failingline = $_.InvocationInfo.Line
                        $positionmsg = $_.InvocationInfo.PositionMessage
                        $pscommandpath = $_.InvocationInfo.PSCommandPath
                        $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
                        $scriptname = $_.InvocationInfo.ScriptName
                        Write-Verbose "Write to log"
                        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
                        Write-Verbose "Errors written to log"
                        Continue
                    }
                }

                $DocumentLibraries = $Lists | Where-Object { (($_.BaseType -eq "DocumentLibrary") -or ($_.BaseType -eq "GenericList")) -and $_.Hidden -eq $False -and $_.Title -notin $SystemLibraries }
            
                $BaseTypeMap = @{
                    0 = 'GenericList'
                    1 = 'DocumentLibrary'
                    3 = 'DiscussionBoard'
                    4 = 'Survey'
                    5 = 'Issue'
                }

                Foreach ($library in $DocumentLibraries) {
                    $baseTypeValue = [int]$library.BaseType

                    If ($BaseTypeMap.ContainsKey($baseTypeValue)) {
                        $baseTypeName = $BaseTypeMap[$baseTypeValue]
                    }
                    Else {
                        $baseTypeName = 'Unknown'
                    }

                    If (-not $library.EnableVersioning) {
                        $results.Add([PSCustomObject]@{
                                Name  = $site.Title
                                Prop  = [PSCustomObject]@{
                                    Library      = $library.Title
                                    Type         = $baseTypeName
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
                            Name  = $site.Title
                            Prop  = [PSCustomObject]@{
                                Library      = $library.Title
                                Type         = $baseTypeName
                                Versioning   = 'Enabled'
                                VersionLimit = $versions
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                }
            }
            Catch {
                Disconnect-PnPOnline -ErrorAction SilentlyContinue
                Write-Warning "Error message: $_"
                $message = "Error connecting to site: $($site.Url)" + $_.ToString()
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
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                Continue
            }
        }

        If ($results) {
            $finding.AffectedObjects = $results
        }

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
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

return Inspect-OneDriveVersionLimit
