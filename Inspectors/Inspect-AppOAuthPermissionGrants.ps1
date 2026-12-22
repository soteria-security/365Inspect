$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-AppOAuthPermissionGrants {
    Try {
        $registeredApps = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/oauth2PermissionGrants").Value

        $results = [System.Collections.ArrayList]::new()

        foreach ($app in $registeredApps) {

            $delegatedPermissions = $app | Where-Object { $_.ConsentType -eq 'Principal' }

            $apiPermissions = $app | Where-Object { $_.ConsentType -eq 'AllPrincipals' }

            $errorMark = $Error.Count
            Try {
                $user = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($app.PrincipalId)" -ErrorAction Stop).displayName
            }
            Catch {
                $user = ''
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            $appDetails = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryObjects/$($app.ClientId)"

            $delegatedScopes = (@($delegatedPermissions.Scope) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ', '
            $apiScopes = (@($apiPermissions.Scope) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ', '

            $result = [PSCustomObject]@{
                User                    = $user
                'Application Name'      = if ([string]::IsNullOrEmpty($appDetails.appDisplayName)) {
                    [string]$appDetails.displayName
                }
                else {
                    [string]$appDetails.appDisplayName
                }
                'Publisher Name'        = $appDetails.publisherName
                'Delegated Permissions' = if ([string]::IsNullOrWhiteSpace($delegatedScopes)) { 'None' } else { $delegatedScopes }
                'API Permissions'       = if ([string]::IsNullOrWhiteSpace($apiScopes)) { 'None' } else { $apiScopes }
            }

            $result | Export-Csv (Join-Path $path 'Application_OAuth_Permission_Grants.csv') -NoTypeInformation -Append

            $message = [PSCustomObject]@{
                Name  = $result.'Application Name'
                Prop  = [PSCustomObject]@{
                    Publisher               = $result.'Publisher Name'
                    'Delegated Permissions' = $result.'Delegated Permissions'
                    'API Permissions'       = $result.'API Permissions'
                }
                State = ''
            }

            $results.Add($message) | Out-Null
        }

        If ($results.count -gt 0) {
            $susPermissions = $results | Where-Object { $_.Prop.'Delegated Permissions' -cmatch "offline_access" -or $_.Prop.'API Permissions' -cmatch "EWS.AccessAsUser.All" -or $_.Prop.'Delegated Permissions' -cmatch "ReadWrite" -or $_.Prop.'API Permissions' -cmatch "ReadWrite.All" }

            if (@($susPermissions | Where-Object { ($_.Prop.'Delegated Permissions' -cmatch "EWS.AccessAsUser.All") -or ($_.Prop.'API Permissions' -cmatch "EWS.AccessAsUser.All") }).Count -gt 0) {
                $discriminator = 'HighRiskPermissionGrant'
            }
            Else {
                $discriminator = 'PermissionGrantsFound'
            }

            $finding.AffectedObjects = $results
            If ($discriminator -in @('PermissionGrantsFound')) { Return $null }
        }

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

Inspect-AppOAuthPermissionGrants
