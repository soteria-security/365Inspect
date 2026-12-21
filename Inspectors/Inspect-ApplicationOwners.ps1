$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-ApplicationOwners {
    Try {
        $excessiveOwnerThreshold = 5

        # First-party Microsoft owner-tenant allowlist (same as other inspectors in the repo).
        $microsoftOwnerTenants = @(
            'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
            '72f988bf-86f1-41af-91ab-2d7cd011db47',
            '9188040d-6c67-4c5b-b112-36a304b66dad'
        )

        # Helper: page a Graph collection endpoint with 429 retry.
        function Invoke-PagedGraph ($uri) {
            $items = [System.Collections.Generic.List[Object]]::new()
            Try {
                $response = Invoke-GraphRequest -Method GET -Uri $uri
            }
            Catch {
                If ($_.Exception.Message -match "(429)") {
                    Start-Sleep -Seconds 5
                    $response = Invoke-GraphRequest -Method GET -Uri $uri
                }
                Else {
                    Throw
                }
            }
            if ($null -ne $response.Value) { $items.AddRange($response.Value) }
            while ($null -ne $response.'@odata.nextlink') {
                Try {
                    $response = Invoke-GraphRequest -Method GET -Uri "$($response.'@odata.nextlink')"
                }
                Catch {
                    If ($_.Exception.Message -match "(429)") {
                        Start-Sleep -Seconds 5
                        $response = Invoke-GraphRequest -Method GET -Uri "$($response.'@odata.nextlink')"
                    }
                    Else {
                        Throw
                    }
                }
                if ($null -ne $response.Value) { $items.AddRange($response.Value) }
            }
            return $items
        }

        # Helper: classify a single owner record.
        function Get-OwnerCategories ($owner) {
            $issues = [System.Collections.Generic.List[String]]::new()
            $type = $owner.'@odata.type'
            if ($type -eq '#microsoft.graph.servicePrincipal') {
                $issues.Add('ServicePrincipalOwner')
            }
            else {
                $upn = $owner.userPrincipalName
                $userType = $owner.userType
                if ($userType -eq 'Guest' -or ($null -ne $upn -and $upn -match '#EXT#')) {
                    $issues.Add('GuestOrExternalOwner')
                }
                if ($null -ne $owner.accountEnabled -and $owner.accountEnabled -eq $false) {
                    $issues.Add('DisabledAccountOwner')
                }
            }
            return $issues
        }

        # Helper: format a single owner for display.
        function Format-Owner ($owner) {
            $type = $owner.'@odata.type'
            if ($type -eq '#microsoft.graph.servicePrincipal') {
                return "$($owner.displayName) (servicePrincipal, appId=$($owner.appId))"
            }
            $upn = if ($null -ne $owner.userPrincipalName) { $owner.userPrincipalName } else { '<no-upn>' }
            $userType = if ($null -ne $owner.userType) { $owner.userType } else { 'Member' }
            $enabled = if ($null -ne $owner.accountEnabled) { $owner.accountEnabled } else { 'unknown' }
            return "$($owner.displayName) ($upn, $userType, enabled=$enabled)"
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        # 1. Application registrations.
        $applications = Invoke-PagedGraph "https://$($global:graphURI)/beta/applications?`$select=id,appId,displayName,publisherDomain,verifiedPublisher"

        foreach ($app in $applications) {
            $owners = Invoke-PagedGraph "https://$($global:graphURI)/beta/applications/$($app.id)/owners?`$select=id,userPrincipalName,displayName,userType,accountEnabled,appId"

            $issueCategories = [System.Collections.Generic.List[String]]::new()
            if ($owners.Count -eq 0) {
                $issueCategories.Add('Orphaned')
            }
            else {
                foreach ($o in $owners) {
                    foreach ($cat in (Get-OwnerCategories $o)) {
                        if ($issueCategories -notcontains $cat) { $issueCategories.Add($cat) }
                    }
                }
                if ($owners.Count -gt $excessiveOwnerThreshold) {
                    $issueCategories.Add('ExcessiveOwnership')
                }
            }

            if ($issueCategories.Count -eq 0) { continue }

            $ownerLines = @($owners | ForEach-Object { Format-Owner $_ })

            $rows.Add([PSCustomObject]@{
                    Name  = $app.displayName
                    Prop  = [PSCustomObject]@{
                        'AppId'             = $app.appId
                        'Publisher'         = if ([string]::IsNullOrEmpty($app.publisherDomain)) { 'None' } else { $app.publisherDomain }
                        'VerifiedPublisher' = if ($null -ne $app.verifiedPublisher.verifiedPublisherId) { 'Yes' } else { 'No' }
                        'ObjectType'        = 'Application'
                        'IssueCategories'   = ($issueCategories -join ', ')
                        'OwnerCount'        = $owners.Count
                        'Owners'            = if ($ownerLines.Count -eq 0) { 'None' } else { ($ownerLines -join '; ') }
                    }
                    State = ''
                })
        }

        # 2. Service principals (Application type only - exclude Microsoft first-party).
        $servicePrincipals = Invoke-PagedGraph "https://$($global:graphURI)/beta/servicePrincipals?`$filter=servicePrincipalType eq 'Application'&`$select=id,appId,displayName,publisherName,appOwnerOrganizationId,verifiedPublisher"

        foreach ($sp in $servicePrincipals) {
            if ($microsoftOwnerTenants -contains $sp.appOwnerOrganizationId) { continue }

            $owners = Invoke-PagedGraph "https://$($global:graphURI)/beta/servicePrincipals/$($sp.id)/owners?`$select=id,userPrincipalName,displayName,userType,accountEnabled,appId"

            $issueCategories = [System.Collections.Generic.List[String]]::new()
            if ($owners.Count -eq 0) {
                $issueCategories.Add('Orphaned')
            }
            else {
                foreach ($o in $owners) {
                    foreach ($cat in (Get-OwnerCategories $o)) {
                        if ($issueCategories -notcontains $cat) { $issueCategories.Add($cat) }
                    }
                }
                if ($owners.Count -gt $excessiveOwnerThreshold) {
                    $issueCategories.Add('ExcessiveOwnership')
                }
            }

            if ($issueCategories.Count -eq 0) { continue }

            $ownerLines = @($owners | ForEach-Object { Format-Owner $_ })

            $rows.Add([PSCustomObject]@{
                    Name  = $sp.displayName
                    Prop  = [PSCustomObject]@{
                        'AppId'             = $sp.appId
                        'Publisher'         = if ([string]::IsNullOrEmpty($sp.publisherName)) { 'None' } else { $sp.publisherName }
                        'VerifiedPublisher' = if ($null -ne $sp.verifiedPublisher.verifiedPublisherId) { 'Yes' } else { 'No' }
                        'ObjectType'        = 'ServicePrincipal'
                        'IssueCategories'   = ($issueCategories -join ', ')
                        'OwnerCount'        = $owners.Count
                        'Owners'            = if ($ownerLines.Count -eq 0) { 'None' } else { ($ownerLines -join '; ') }
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $hasGuestOwner = $rows | Where-Object { $_.Prop.IssueCategories -match 'GuestOrExternalOwner' }
            $hasOrphaned = $rows | Where-Object { $_.Prop.IssueCategories -match 'Orphaned' -or $_.Prop.IssueCategories -match 'DisabledAccountOwner' }
            $finding.AffectedObjects = $rows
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

Return Inspect-ApplicationOwners
