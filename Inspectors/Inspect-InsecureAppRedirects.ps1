$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-InsecureAppRedirects {
    Try {
        $apps = [System.Collections.Generic.List[Object]]::new()
        $query = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/applications?`$select=displayName,id,web,publicClient,spa&`$top=999"
        If ($query.Value) { $apps.AddRange($query.Value) }
        While ($query.'@odata.nextLink') {
            $query = Invoke-GraphRequest -Method GET -Uri $query.'@odata.nextLink'
            If ($query.Value) { $apps.AddRange($query.Value) }
        }

        $affectedApps = [System.Collections.Generic.List[Object]]::new()
        $exportData   = [System.Collections.Generic.List[Object]]::new()
        $nonLocalhostFlagged = $false

        ForEach ($app in $apps) {
            $allUris = @()
            If ($app.web.redirectUris)          { $allUris += $app.web.redirectUris }
            If ($app.publicClient.redirectUris) { $allUris += $app.publicClient.redirectUris }
            If ($app.spa.redirectUris)          { $allUris += $app.spa.redirectUris }

            If ($allUris.Count -eq 0) { Continue }

            $flaggedUris = [System.Collections.Generic.List[Object]]::new()

            ForEach ($uri in $allUris) {
                If ($uri -match '\*') {
                    $flaggedUris.Add([PSCustomObject]@{ Uri = $uri; Reason = "Wildcard - allows authorization code interception" })
                    $nonLocalhostFlagged = $true
                }
                ElseIf ($uri -match '^http://' -and $uri -notmatch '^http://(localhost|127\.0\.0\.1)') {
                    $flaggedUris.Add([PSCustomObject]@{ Uri = $uri; Reason = "HTTP (non-HTTPS) - tokens transmitted unencrypted" })
                    $nonLocalhostFlagged = $true
                }
                ElseIf ($uri -match '^https?://(localhost|127\.0\.0\.1)') {
                    $flaggedUris.Add([PSCustomObject]@{ Uri = $uri; Reason = "Localhost - verify this is not a production application" })
                }
            }

            If ($flaggedUris.Count -eq 0) { Continue }

            $entry = [PSCustomObject]@{
                Name  = "$($app.displayName) (App ID: $($app.id))"
                Prop  = [PSCustomObject]@{}
                State = ''
            }

            ForEach ($flagged in $flaggedUris) {
                $entry.Prop | Add-Member -MemberType NoteProperty -Name "Redirect URI: $($flagged.Uri)" -Value $flagged.Reason
                $exportData.Add([PSCustomObject]@{
                    AppName     = $app.displayName
                    AppId       = $app.id
                    RedirectUri = $flagged.Uri
                    Reason      = $flagged.Reason
                })
            }

            $affectedApps.Add($entry)
        }

        If ($affectedApps.Count -gt 0) {
            $exportData | ConvertTo-Json -Depth 5 | Out-File -Path (Join-Path $path 'InsecureAppRedirects.json')
            $exportData | Export-Excel -Path (Join-Path $path 'InsecureAppRedirects.xlsx') -AutoSize -TableStyle Medium2 -WorksheetName "InsecureAppRedirects"
            $finding.AffectedObjects = $affectedApps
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

Return Inspect-InsecureAppRedirects
