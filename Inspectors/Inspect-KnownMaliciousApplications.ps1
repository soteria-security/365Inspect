$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-KnownMaliciousApplications {
    Try {
        $results = [System.Collections.ArrayList]::new()
        <# $maliciousData = @{
            'PerfectData Software'            = 'ff8d92dc-3d82-41d6-bcbd-b9174d163620'
            'eM Client'                       = 'e9a7fea1-1cc0-4cd9-a31b-9137ca5deedd'
            'CloudSponge'                     = 'a43e5392-f48b-46a4-a0f1-098b5eeb4757'
            'rClone'                          = 'b15665d9-eda6-4092-8539-0eec376afd59'
            'Newsletter Software Supermailer' = 'a245e8c0-b53c-4b67-9b45-751d1dff8e6b'
            'Edison Mail'                     = '62db40a4-2c7e-4373-a609-eda138798962'
            'Zoominfo Login'                  = '858d7e42-35f0-44b7-9033-df309239a47f'
            'ZoomInfo Communitiez Login'      = '497ac034-5120-4c1a-929a-0351f5c09918'
            'SigParser'                       = 'caffae8c-0882-4c81-9a27-d1803af53a40'
            'Fastmail'                        = '77468577-4f6e-40e7-b745-11d3d0c28095'
            'PostBox'                         = '179d5108-412b-4c95-8e34-06786784ab39'
            'Spike'                           = '946c777c-bc85-489e-b034-392389ae23d6'
        } #>

        # Maintained list of known malicious applications
        $url = "https://raw.githubusercontent.com/randomaccess3/detections/refs/heads/main/M365_Oauth_Apps/MaliciousOauthAppDetections.json"

        $data = Invoke-RestMethod -Uri $url

        $maliciousData = $data.applications

        $maliciousURIs = @("^http://localhost:\d+/access/?$", "^https://.*?/steptwo$", "^http://.*?/steptwo$")

        $servicePrincipals = [System.Collections.ArrayList]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals")

        $servicePrincipals.AddRange(($query).Value)

        if ($query.'@odata.nextlink') {
            $request = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            $servicePrincipals.AddRange($request.Value)
            while ($null -ne $request.'@odata.nextlink') {
                $request = (Invoke-GraphRequest -Method GET -Uri "$($request.'@odata.nextlink')")
                $servicePrincipals.AddRange($request.Value)
            }
        }

        $svcPrincipals = $servicePrincipals | Where-Object {
            ($_.appOwnerOrganizationId -ne (Get-MgOrganization).id) -and (
                $_.displayName -in $maliciousData.name -or
                $_.appId -in $maliciousData.appid -or
                ($_.spa.redirectUris -and ($_.spa.redirectUris -match ($maliciousURIs -join '|'))) -or
                ($_.web.redirectUris -and ($_.web.redirectUris -match ($maliciousURIs -join '|'))) -or
                ($_.replyUrls -and ($_.replyUrls -match ($maliciousURIs -join '|')))
            )
        }
        
        $applications = [System.Collections.ArrayList]::new()

        $query = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/applications")

        $applications.AddRange(($query).Value)

        if ($query.'@odata.nextlink') {
            $request = (Invoke-GraphRequest -Method GET -Uri "$($query.'@odata.nextlink')")
            $applications.AddRange($request.Value)
            while ($null -ne $request.'@odata.nextlink') {
                $request = (Invoke-GraphRequest -Method GET -Uri "$($request.'@odata.nextlink')")
                $applications.AddRange($request.Value)
            }
        }

        $registeredApps = $applications | Where-Object {
            ($_.displayName -in $maliciousData.name -or
            $_.appId -in $maliciousData.appid -or
            ($_.spa.redirectUris -and ($_.spa.redirectUris -match ($maliciousURIs -join '|'))) -or
            ($_.web.redirectUris -and ($_.web.redirectUris -match ($maliciousURIs -join '|'))) -or
            ($_.replyUrls -and ($_.replyUrls -match ($maliciousURIs -join '|'))))
        }

        ForEach ($principal in $svcPrincipals) {
            $matchedProperties = [System.Collections.ArrayList]::new()
            if ($principal.displayName -in $maliciousData.name) { $matchedProperties.Add("Application Name") }
            if ($principal.appId -in $maliciousData.appid) { $matchedProperties.Add("Application ID") }
            if ($principal.replyUrls -and ($principal.replyUrls -match ($maliciousURIs -join '|'))) { $matchedProperties.Add("Reply URLs") }

            $appOwnerDetails = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals/$($principal.id)") 
            $results.Add([PSCustomObject]@{
                    Name  = "Enterprise Application"
                    Prop  = [PSCustomObject]@{
                        ApplicationName  = $principal.displayName
                        AppID            = $principal.AppID
                        ApplicationOwner = [PSCustomObject]@{
                            TenantID      = $appOwnerDetails.appOwnerOrganizationId
                            PublisherName = $appOwnerDetails.publisherName
                        }
                        ReplyURLs        = $principal.replyUrls -join ' | '
                        Matched          = $matchedProperties -join ", "
                    }
                    State = ''
                })
        }

        ForEach ($app in $registeredApps) {
            $matchedProperties = [System.Collections.ArrayList]::new()
            if ($app.displayName -in $maliciousData.name) { $matchedProperties.Add("Application Name") }
            if ($app.appId -in $maliciousData.appid) { $matchedProperties.Add("Application ID") }
            if ($app.spa.redirectUris -and ($app.spa.redirectUris -match ($maliciousURIs -join '|'))) { $matchedProperties.Add("SPA Redirect URL") }
            if ($app.web.redirectUris -and ($app.web.redirectUris -match ($maliciousURIs -join '|'))) { $matchedProperties.Add("Web Redirect URL") }
            if ($app.replyUrls -and ($app.replyUrls -match ($maliciousURIs -join '|'))) { $matchedProperties.Add("Reply URLs") }

            $errorMark = $Error.Count
            Try {
                $appOwners = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/applications/$($app.AppID)/owners").value
            }
            Catch {
                If ($_.Exception.Message -match 'does not exist or one of its queried reference-property objects are not present.') {
                    $appOwners = ''
                }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            $ownerNames = ($appOwners.displayName | Where-Object { -NOT [string]::IsNullOrWhiteSpace($_) }) -join ", "
            If ([string]::IsNullOrWhiteSpace($ownerNames)) { $ownerNames = 'None' }

            $result = [PSCustomObject]@{
                Name  = "Registered Application"
                Prop  = [PSCustomObject]@{
                    ApplicationName  = $app.displayName
                    AppID            = $app.AppID
                    ApplicationOwner = $ownerNames
                    Matched          = $matchedProperties -join ", "
                }
                State = ''
            }

            If (-NOT [string]::IsNullOrEmpty($app.spa.redirectUris)) {
                $result.Prop | Add-Member -NotePropertyName 'SPA Redirect URIs' -NotePropertyValue ($app.spa.redirectUris -join " | ")
            }
            If (-NOT [string]::IsNullOrEmpty($app.web.redirectUris)) {
                $result.Prop | Add-Member -NotePropertyName 'Web Redirect URIs' -NotePropertyValue ($app.web.redirectUris -join " | ")
            }

            $results.Add($result)
        }

        $final = $results | Group-Object { $_.Prop.ApplicationName },
        { $_.Prop.AppID } | ForEach-Object {
            $groupedItem = $_.Group | Select-Object -First 1
            $expectedAppID = $maliciousData[$groupedItem.Prop.ApplicationName]
            $isSpoofed = $expectedAppID -and ($groupedItem.Prop.AppID -ne $expectedAppID)
            $groupedItem.Prop | Add-Member -NotePropertyName SpoofedApplication -NotePropertyValue $isSpoofed
            $groupedItem
        }
        
        $finding.AffectedObjects = $final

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

Return Inspect-KnownMaliciousApplications
