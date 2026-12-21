$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-ThirdPartyAIAppConsent {
    Try {
        $graphAppId = '00000003-0000-0000-c000-000000000000'

        $microsoftOwnerTenants = @(
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
            '72f988bf-86f1-41af-91ab-2d7cd011db47',
            '9188040d-6c67-4c5b-b112-36a304b66dad'
        )

        # Attribution list. Publisher domains and names only, deliberately no application IDs:
        # a vendor's global appId cannot be sourced from vendor documentation reliably enough to
        # put a GUID in a client deliverable. These are public corporate domains, so a match is a
        # verifiable statement rather than an inference. The list is non-exhaustive by design and
        # is intended to be extended as engagements encounter new vendors.
        $aiVendorDomains = @(
            'openai.com', 'anthropic.com', 'perplexity.ai', 'glean.com', 'otter.ai',
            'fireflies.ai', 'read.ai', 'grammarly.com', 'notion.so', 'writer.com',
            'jasper.ai', 'copy.ai', 'gamma.app', 'tldv.io', 'avoma.com', 'gong.io',
            'chorus.ai', 'sembly.ai', 'supernormal.com', 'fathom.video', 'krisp.ai',
            'mem.ai', 'rewind.ai', 'cohere.com', 'mistral.ai', 'huggingface.co',
            'clari.com', 'attention.com', 'circleback.ai', 'granola.ai', 'limitless.ai'
        )
        $aiVendorNameFragments = @(
            'openai', 'anthropic', 'perplexity', 'glean', 'otter.ai', 'fireflies',
            'read.ai', 'grammarly', 'jasper', 'copy.ai', 'gamma', 'tldv', 'avoma',
            'sembly', 'supernormal', 'fathom', 'krisp', 'cohere', 'mistral',
            'hugging face', 'circleback', 'granola', 'limitless'
        )

        # Behavioral test. Scopes that let an application read tenant content of the kind an AI
        # recorder or assistant ingests. Matching two or more is the signal; one alone is common.
        $contentScopes = @(
            'OnlineMeetings.Read', 'OnlineMeetings.ReadWrite', 'OnlineMeetingTranscript.Read.All',
            'OnlineMeetingRecording.Read.All', 'CallRecords.Read.All', 'CallRecord.Read.All',
            'Chat.Read', 'Chat.ReadWrite', 'ChannelMessage.Read.All',
            'Mail.Read', 'Mail.ReadWrite', 'Files.Read.All', 'Files.ReadWrite.All',
            'Sites.Read.All', 'Calendars.Read', 'Calendars.ReadWrite'
        )

        function Invoke-PagedGraph ($uri) {
            $items = [System.Collections.Generic.List[Object]]::new()
            $errorMark = $Error.Count
            Try {
                $response = Invoke-GraphRequest -Method GET -Uri $uri
            }
            Catch {
                If ($_.Exception.Message -match "(429)") {
                    Start-Sleep -Seconds 5
                    $response = Invoke-GraphRequest -Method GET -Uri $uri
                }
                Else { Throw }
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
            if ($null -ne $response.Value) { $items.AddRange($response.Value) }
            while ($null -ne $response.'@odata.nextlink') {
                $errorMark2 = $Error.Count
                Try {
                    $response = Invoke-GraphRequest -Method GET -Uri "$($response.'@odata.nextlink')"
                }
                Catch {
                    If ($_.Exception.Message -match "(429)") {
                        Start-Sleep -Seconds 5
                        $response = Invoke-GraphRequest -Method GET -Uri "$($response.'@odata.nextlink')"
                    }
                    Else { Throw }
                    While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
                }
                if ($null -ne $response.Value) { $items.AddRange($response.Value) }
            }
            return $items
        }

        function Test-AIVendor ($sp) {
            $haystack = @(
                "$($sp.publisherName)",
                "$($sp.verifiedPublisher.displayName)",
                "$($sp.displayName)",
                "$($sp.homepage)",
                "$($sp.publisherDomain)"
            ) -join ' '
            $haystack = $haystack.ToLower()
            foreach ($d in $aiVendorDomains) { if ($haystack -like "*$d*") { return $d } }
            foreach ($n in $aiVendorNameFragments) { if ($haystack -like "*$n*") { return $n } }
            return $null
        }

        $tenantId = "$((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization").value.id)"

        $servicePrincipals = Invoke-PagedGraph "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=servicePrincipalType eq 'Application'&`$select=id,appId,displayName,publisherName,appOwnerOrganizationId,verifiedPublisher,homepage,signInAudience,tags,accountEnabled"
        $spById = @{}
        foreach ($sp in $servicePrincipals) { $spById["$($sp.id)"] = $sp }

        $graphSp = @($servicePrincipals | Where-Object { "$($_.appId)" -eq $graphAppId })[0]
        if ($null -eq $graphSp) {
            $graphSp = @((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$filter=appId eq '$graphAppId'").value)[0]
        }
        $appRoleValueById = @{}
        foreach ($appRole in @($graphSp.appRoles)) { $appRoleValueById["$($appRole.id)"] = "$($appRole.value)" }

        $grants = Invoke-PagedGraph "https://$(@($global:graphURI))/beta/oauth2PermissionGrants"

        $delegatedByClient = @{}
        foreach ($grant in $grants) {
            $clientId = "$($grant.clientId)"
            if (-not $delegatedByClient.ContainsKey($clientId)) {
                $delegatedByClient[$clientId] = [PSCustomObject]@{
                    Scopes       = [System.Collections.Generic.List[String]]::new()
                    HasAllUsers  = $false
                    HasPrincipal = $false
                }
            }
            foreach ($s in @("$($grant.scope)".Split(' '))) {
                if (-not [string]::IsNullOrWhiteSpace($s) -and $delegatedByClient[$clientId].Scopes -notcontains $s) {
                    $delegatedByClient[$clientId].Scopes.Add($s.Trim())
                }
            }
            if ("$($grant.consentType)" -eq 'AllPrincipals') { $delegatedByClient[$clientId].HasAllUsers = $true }
            else { $delegatedByClient[$clientId].HasPrincipal = $true }
        }

        $appRolesByPrincipal = @{}
        $errorMark = $Error.Count
        Try {
            foreach ($assignment in (Invoke-PagedGraph "https://$(@($global:graphURI))/beta/servicePrincipals/$($graphSp.id)/appRoleAssignedTo")) {
                if ("$($assignment.principalType)" -ne 'ServicePrincipal') { continue }
                $pid = "$($assignment.principalId)"
                if (-not $appRolesByPrincipal.ContainsKey($pid)) { $appRolesByPrincipal[$pid] = [System.Collections.Generic.List[String]]::new() }
                $roleValue = $appRoleValueById["$($assignment.appRoleId)"]
                if (-not [string]::IsNullOrWhiteSpace($roleValue) -and $appRolesByPrincipal[$pid] -notcontains $roleValue) {
                    $appRolesByPrincipal[$pid].Add($roleValue)
                }
            }
        }
        Catch {
            $appRolesByPrincipal = @{}
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $vendorCount = 0
        $shapeCount = 0

        $candidateIds = @(@($delegatedByClient.Keys) + @($appRolesByPrincipal.Keys) | Select-Object -Unique)

        foreach ($spId in $candidateIds) {
            if (-not $spById.ContainsKey($spId)) { continue }
            $sp = $spById[$spId]
            if ($microsoftOwnerTenants -contains "$($sp.appOwnerOrganizationId)") { continue }

            $delegated = @()
            $userConsented = $false
            if ($delegatedByClient.ContainsKey($spId)) {
                $delegated = @($delegatedByClient[$spId].Scopes)
                $userConsented = $delegatedByClient[$spId].HasPrincipal
            }
            $application = @()
            if ($appRolesByPrincipal.ContainsKey($spId)) { $application = @($appRolesByPrincipal[$spId]) }

            $allScopes = @($delegated) + @($application)
            if ($allScopes.Count -eq 0) { continue }

            $matchedContent = @($allScopes | Where-Object { $contentScopes -contains $_ } | Select-Object -Unique)
            $isExternallyHomed = (-not [string]::IsNullOrWhiteSpace("$($sp.appOwnerOrganizationId)")) -and ("$($sp.appOwnerOrganizationId)" -ne $tenantId)

            $vendorMatch = Test-AIVendor $sp
            $shapeMatch = ($isExternallyHomed -and $userConsented -and $matchedContent.Count -ge 2)

            if ($null -eq $vendorMatch -and -not $shapeMatch) { continue }

            if ($null -ne $vendorMatch) {
                $vendorCount = $vendorCount + 1
                $basis = "Publisher attribution: matched '$vendorMatch'"
                $confidence = 'Attributed'
            }
            else {
                $shapeCount = $shapeCount + 1
                $basis = "Permission shape: externally homed, user-consented, and holding $($matchedContent.Count) content permissions"
                $confidence = 'Inferred, vendor not attributed'
            }

            $rows.Add([PSCustomObject]@{
                    Name  = "$($sp.displayName)"
                    Prop  = [PSCustomObject]@{
                        'Classification Basis'   = $basis
                        'Confidence'             = $confidence
                        'AppId'                  = "$($sp.appId)"
                        'Publisher'              = if ([string]::IsNullOrWhiteSpace("$($sp.publisherName)")) { 'None' } else { "$($sp.publisherName)" }
                        'VerifiedPublisher'      = if ([string]::IsNullOrWhiteSpace("$($sp.verifiedPublisher.displayName)")) { 'No' } else { "$($sp.verifiedPublisher.displayName)" }
                        'HomeTenant'             = if ($isExternallyHomed) { "External ($($sp.appOwnerOrganizationId))" } else { 'This tenant' }
                        'ConsentType'            = if ($userConsented) { 'User consent present' } else { 'Admin consent only' }
                        'ContentPermissions'     = if ($matchedContent.Count -eq 0) { 'None' } else { ($matchedContent -join ', ') }
                        'DelegatedScopeCount'    = @($delegated).Count
                        'ApplicationRoleCount'   = @($application).Count
                        'AccountEnabled'         = "$($sp.accountEnabled)"
                        'Action'                 = 'Verify against the approved AI vendor list, then revoke, re-scope, or record an exception'
                    }
                    State = ''
                })
        }

        if ($rows.Count -eq 0) { Return $null }

        $coverage = 'Coverage note: attribution uses a non-exhaustive publisher list, so an unlisted AI vendor is only reported if it also matches the permission-shape test. Applications homed in this tenant and applications with admin consent only are excluded from the behavioral test by design.'
        if ($appRolesByPrincipal.Count -eq 0) {
            $coverage = $coverage + ' Application-permission grants against Microsoft Graph could not be read, so this run covers delegated grants only.'
        }

        $finding.AffectedObjects = $rows

        Return $finding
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

Return Inspect-ThirdPartyAIAppConsent
