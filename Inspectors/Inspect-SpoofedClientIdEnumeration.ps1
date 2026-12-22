$ErrorActionPreference = "Stop"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$path = @($global:deliverables_path)

Function Inspect-SpoofedClientIdEnumeration {
    Try {
        $distinctClientIdThreshold = 5
        $flaggedEventThreshold = 20

        # SOTERIA-VERIFIED: Microsoft Entra ID retains sign-in logs for 30 days under Entra ID P1
        # and P2, so 30 days is the entire queryable window and also the bound on a clean result.
        $retentionWindowDays = 30

        # Sign-in log volume in a large tenant is unbounded, so paging is capped and truncation is
        # reported rather than silently swallowed.
        $maxPages = 25
        $maxAccountEntries = 250

        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding
        # definitions declare, resolved through the shared rule table rather than a token
        # comparison kept here. One vocabulary, one place to correct a rule, and the catalog is
        # read once per run instead of once per inspector.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)
        # SOTERIA-VERIFIED: "You must have a Microsoft Entra ID P1 or P2 license to download
        # sign-in logs using the Microsoft Graph API." Without it the control cannot be evaluated
        # at all, and the correct finding is the absence of investigative capability.
        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Credential Validation Attempts Using Spoofed OAuth Client Identifiers'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable Microsoft Graph access to sign-in logs.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        # Codes returned before the submitted password is confirmed valid. Their presence means the
        # attacker learned only that the account exists or is locked, not that the password worked.
        # SOTERIA-VERIFIED: 50126 InvalidUserNameOrPassword, 50034 UserAccountNotFound,
        # 50053 account locked by smart lockout or blocked source address.
        #
        # 50034 is retained in the filter for forward compatibility but is expected to match nothing:
        # Proofpoint reports that Entra ID does not write the invalid-username case to the sign-in log
        # at all. This is precisely why the account list this inspector produces is a floor and not a
        # ceiling, and it is why no volume of clean results can prove the tenant was not enumerated.
        $credentialProbeCodes = @(50126, 50034, 50053)

        # Codes reachable only after the submitted password validates, so any one of them returned
        # against a fabricated client identifier confirms the password was correct.
        #
        # SOTERIA-VERIFIED: 700016 (UnauthorizedClient_DoesNotMatchRequest) is corroborated by
        # Proofpoint, which states it is "returned for a valid username and password" when a spoofed
        # application identifier is used. That single code carries the Critical branch.
        #
        # NOT VERIFIED: the remaining five (50076 and 50079 multifactor authentication required or
        # enrollment required, 50158 external security challenge not satisfied, 53003
        # BlockedByConditionalAccess, 50055 InvalidPasswordExpiredPassword) all exist as documented,
        # but neither Microsoft nor Proofpoint states that they are reached only after the password
        # validates. They are included because each logically implies a successful password check,
        # and in practice they are unlikely to appear here because 700016 is returned first for an
        # application that does not exist. Removing them narrows the Critical branch to 700016 only.
        $postPasswordCodes = @(700016, 50076, 50079, 50158, 53003, 50055)

        $allCodes = $credentialProbeCodes + $postPasswordCodes

        # Every service principal appId in the tenant. A flagged event is one naming an application
        # identifier that resolves to nothing here, so this set must be complete and is not capped.
        # SOTERIA-VERIFIED: the default and maximum page size for servicePrincipals is 100 objects,
        # so paging is mandatory rather than optional.
        # registeredAppIdPrefixes holds each registered identifier truncated at its final hyphen.
        # UNK_pyreq2323 randomized only the last six digits of the real Office 365 Exchange Online
        # identifier (00000002-0000-0ff1-ce00-000000XXXXXX), so its spoofed values share every group
        # but the last with an application that genuinely exists in the tenant. Comparing prefixes
        # surfaces that class of near miss without hardcoding a list of Microsoft first-party IDs.
        $registeredAppIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $registeredAppIdPrefixes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $spQuery = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/servicePrincipals?`$select=appId&`$top=100"
        While ($null -ne $spQuery) {
            Foreach ($servicePrincipal in $spQuery.Value) {
                If (-not [string]::IsNullOrWhiteSpace($servicePrincipal.appId)) {
                    [void]$registeredAppIds.Add($servicePrincipal.appId)
                    $prefixEnd = ([string]$servicePrincipal.appId).LastIndexOf('-')
                    If ($prefixEnd -gt 0) { [void]$registeredAppIdPrefixes.Add(([string]$servicePrincipal.appId).Substring(0, $prefixEnd)) }
                }
            }
            If ($null -eq $spQuery.'@odata.nextLink') { Break }
            $spQuery = Invoke-GraphRequest -Method GET -Uri $spQuery.'@odata.nextLink'
        }

        $windowStart = (Get-Date).ToUniversalTime().AddDays(-$retentionWindowDays).ToString('yyyy-MM-ddTHH:mm:ssZ')

        # SOTERIA-VERIFIED: createdDateTime supports $filter with eq, le, and ge, and status
        # supports $filter with eq on the errorCode property only, so the code union is expressed
        # as an or-chain of equality tests rather than an in clause.
        $codeFilter = (($allCodes | ForEach-Object { "status/errorCode eq $($_)" }) -join ' or ')
        $baseFilter = "createdDateTime ge $($windowStart) and ($($codeFilter))"

        # SOTERIA-VERIFIED: signInEventTypes supports $filter with eq and ne, and only interactive
        # sign-ins are returned unless an explicit filter is set, so the interactive and
        # non-interactive categories are issued as two separate queries.
        $queryUris = @(
            "https://$(@($global:graphURI))/beta/auditLogs/signIns?`$filter=$($baseFilter)&`$top=1000",
            "https://$(@($global:graphURI))/beta/auditLogs/signIns?`$filter=$($baseFilter) and signInEventTypes/any(t: t eq 'nonInteractiveUser')&`$top=1000"
        )

        $flagged = [System.Collections.Generic.List[Object]]::new()
        $pageCeilingReached = $false

        # The two queries are combined into one set, so events are keyed by sign-in id to make that
        # a true union. Every reported count depends on it rather than on the two result sets being
        # disjoint, which is a property of the signInEventTypes filter and not of this inspector.
        $seenSignInIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        Foreach ($queryUri in $queryUris) {
            $nextUri = $queryUri
            $pagesRead = 0
            While ($null -ne $nextUri -and $pagesRead -lt $maxPages) {
                $response = Invoke-GraphRequest -Method GET -Uri $nextUri
                $pagesRead++

                Foreach ($signIn in $response.Value) {
                    # Entra ID records whatever client_id the requestor submitted but resolves the
                    # friendly name only for applications that exist, so a blank display name beside
                    # a populated identifier is the signal. authenticationProtocol is not filterable,
                    # so the ropc value is read client side for reporting rather than for selection.
                    If (-not [string]::IsNullOrWhiteSpace($signIn.appDisplayName)) { Continue }

                    # A blank identifier as well means a malformed client_id, which is still flagged
                    # but is counted separately from identifiers that were merely never registered.
                    If (-not [string]::IsNullOrWhiteSpace($signIn.appId) -and $registeredAppIds.Contains($signIn.appId)) { Continue }

                    If (-not $seenSignInIds.Add([string]$signIn.id)) { Continue }

                    $flagged.Add($signIn)
                }

                $nextUri = $response.'@odata.nextLink'
            }
            If ($null -ne $nextUri) { $pageCeilingReached = $true }
        }

        If ($flagged.Count -eq 0) { Return $null }

        # Raw evidence export. Sign-in log retention is 30 days, so the full flagged set is written
        # out while it still exists rather than left to be re-queried later.
        $flagged | Select-Object `
            @{n = 'CreatedDateTime'; e = { $_.createdDateTime } }, `
            @{n = 'UserPrincipalName'; e = { $_.userPrincipalName } }, `
            @{n = 'AppId'; e = { $_.appId } }, `
            @{n = 'AppDisplayName'; e = { $_.appDisplayName } }, `
            @{n = 'ErrorCode'; e = { $_.status.errorCode } }, `
            @{n = 'FailureReason'; e = { $_.status.failureReason } }, `
            @{n = 'IpAddress'; e = { $_.ipAddress } }, `
            @{n = 'UserAgent'; e = { $_.userAgent } }, `
            @{n = 'ClientAppUsed'; e = { $_.clientAppUsed } }, `
            @{n = 'AuthenticationProtocol'; e = { $_.authenticationProtocol } }, `
            @{n = 'SignInEventTypes'; e = { ($_.signInEventTypes -join '; ') } }, `
            @{n = 'CorrelationId'; e = { $_.correlationId } }, `
            @{n = 'SignInId'; e = { $_.id } } |
            Export-Csv (Join-Path $path 'Spoofed_ClientId_Enumeration_Events.csv') -NoTypeInformation

        $unregisteredIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $lookalikeIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $sourceAddresses = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $userAgents = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $malformedCount = 0
        $ropcCount = 0
        $smartLockoutCount = 0
        $postPasswordObserved = $false

        Foreach ($signIn in $flagged) {
            If ([string]::IsNullOrWhiteSpace($signIn.appId)) { $malformedCount++ }
            Else {
                [void]$unregisteredIds.Add($signIn.appId)
                $prefixEnd = ([string]$signIn.appId).LastIndexOf('-')
                If ($prefixEnd -gt 0 -and $registeredAppIdPrefixes.Contains(([string]$signIn.appId).Substring(0, $prefixEnd))) {
                    [void]$lookalikeIds.Add($signIn.appId)
                }
            }

            If (-not [string]::IsNullOrWhiteSpace($signIn.ipAddress)) { [void]$sourceAddresses.Add($signIn.ipAddress) }
            If (-not [string]::IsNullOrWhiteSpace($signIn.userAgent)) { [void]$userAgents.Add($signIn.userAgent) }

            # SOTERIA-VERIFIED: authenticationProtocol carries the value ropc for the Resource Owner
            # Password Credentials grant. It is recorded rather than required, because the property
            # is not populated on every event and cannot be filtered server side.
            If ($signIn.authenticationProtocol -eq 'ropc') { $ropcCount++ }
            If ($signIn.status.errorCode -eq 50053) { $smartLockoutCount++ }
            If ($postPasswordCodes -contains $signIn.status.errorCode) { $postPasswordObserved = $true }
        }

        $accountGroups = $flagged | Group-Object -Property userPrincipalName
        $entriesAdded = 0

        Foreach ($accountGroup in $accountGroups) {
            If ($entriesAdded -ge $maxAccountEntries) { Break }

            $accountName = If ([string]::IsNullOrWhiteSpace($accountGroup.Name)) { 'Not recorded on the sign-in event' } Else { $accountGroup.Name }
            $accountEvents = $accountGroup.Group
            $accountCodes = @($accountEvents | ForEach-Object { $_.status.errorCode } | Sort-Object -Unique)
            $accountIds = @($accountEvents | Where-Object { -not [string]::IsNullOrWhiteSpace($_.appId) } | ForEach-Object { $_.appId } | Sort-Object -Unique)
            $accountAddresses = @($accountEvents | Where-Object { -not [string]::IsNullOrWhiteSpace($_.ipAddress) } | ForEach-Object { $_.ipAddress } | Sort-Object -Unique)
            $accountTimes = @($accountEvents | ForEach-Object { $_.createdDateTime } | Sort-Object)
            $accountPostPassword = ($accountCodes | Where-Object { $postPasswordCodes -contains $_ } | Measure-Object).Count -gt 0

            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = $accountName
                    Prop  = [PSCustomObject]@{
                        'Failed Event Count'                       = ($accountEvents | Measure-Object).Count
                        'Distinct Unregistered Client Identifiers' = ($accountIds | Measure-Object).Count
                        'Observed Error Codes'                     = ($accountCodes -join ', ')
                        'First Seen'                               = @($accountTimes)[0]
                        'Last Seen'                                = @($accountTimes)[-1]
                        'Source Addresses'                         = If (($accountAddresses | Measure-Object).Count -gt 0) { ($accountAddresses -join ', ') } Else { 'Not recorded on the sign-in events' }
                        'Post-Password Code Returned'              = $accountPostPassword
                    }
                    State = ''
                })
            $entriesAdded++
        }

        If (($accountGroups | Measure-Object).Count -gt $maxAccountEntries) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Truncated - Per-Account Entries Exceeded the Reporting Cap'
                    Prop  = [PSCustomObject]@{
                        'Accounts Listed'                = $entriesAdded
                        'Accounts Affected'              = ($accountGroups | Measure-Object).Count
                        'Accounts Omitted From This List' = (($accountGroups | Measure-Object).Count - $entriesAdded)
                        'Complete Evidence'              = 'Every flagged event for every affected account is in Client Deliverables\Spoofed_ClientId_Enumeration_Events.csv.'
                    }
                    State = ''
                })
        }

        $finding.AffectedObjects.Add([PSCustomObject]@{
                Name  = 'Campaign Totals'
                Prop  = [PSCustomObject]@{
                    'Total Flagged Events'                     = $flagged.Count
                    'Distinct Unregistered Client Identifiers' = $unregisteredIds.Count
                    'Identifiers Mimicking a Registered App'   = $lookalikeIds.Count
                    'Malformed Client Identifier Events'       = $malformedCount
                    'Distinct Accounts Targeted'               = ($accountGroups | Measure-Object).Count
                    'Distinct Source Addresses'                = $sourceAddresses.Count
                    'Distinct User Agents'                     = If ($userAgents.Count -gt 0) { ($userAgents -join ' | ') } Else { 'Not recorded on the sign-in events' }
                    'Events Explicitly Recorded As ropc'       = $ropcCount
                    'Smart Lockout Responses (AADSTS50053)'    = $smartLockoutCount
                    'Retention Window Assessed (Days)'         = $retentionWindowDays
                    'Page Ceiling Reached'                     = $pageCeilingReached
                }
                State = ''
            })

        # Priority order. A confirmed password outranks volume, because a single post-password code
        # is a compromise while a large volume of pre-password codes is still only an attempt.
        $discriminator = If ($postPasswordObserved) {
            'ValidatedCredentialsObserved'
        }
        ElseIf ($unregisteredIds.Count -ge $distinctClientIdThreshold -or $flagged.Count -ge $flaggedEventThreshold) {
            'EnumerationCampaignObserved'
        }
        Else {
            'LowVolumeAnomaly'
        }

        If ($discriminator -in @('LowVolumeAnomaly')) { Return $null }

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

Return Inspect-SpoofedClientIdEnumeration
