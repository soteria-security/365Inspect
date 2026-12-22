$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Get-AuthenticationContextList {
    # SOTERIA-VERIFIED 2026-11-02: GET /identity/conditionalAccess/authenticationContextClassReferences
    # resolves on the Graph v1.0 CSDL to a microsoft.graph.authenticationContextClassReference
    # collection carrying id, displayName, description, and isAvailable. The least-privileged
    # application permission is AuthenticationContext.Read.All; Policy.Read.ConditionalAccess also
    # grants it and is what Create-365InspectApp.ps1 declares. Policy.Read.All does NOT grant it,
    # so do not "simplify" this to the broader scope.
    # https://learn.microsoft.com/en-us/graph/api/resources/authenticationcontextclassreference?view=graph-rest-1.0
    $contexts = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/authenticationContextClassReferences"

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri
        Foreach ($item in @($page.value)) { $contexts.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @($contexts)
}

Function Get-ConditionalAccessPolicyList {
    $policies = [System.Collections.Generic.List[Object]]::new()
    $uri = "https://$(@($global:graphURI))/v1.0/identity/conditionalAccess/policies"

    While (-not [string]::IsNullOrWhiteSpace($uri)) {
        $page = Invoke-GraphRequest -Method GET -Uri $uri
        Foreach ($item in @($page.value)) { $policies.Add($item) }
        $uri = "$($page.'@odata.nextLink')"
    }

    Return @($policies)
}

Function Inspect-CA_AuthenticationContextEnforcement {
    Try {
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P1' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - authentication context enforcement could not be evaluated'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Detail'          = "$(Get-LicenseGateDetail -Requirement 'Microsoft Entra ID P1')"
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable Conditional Access and authentication context values, then re-run this inspector.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }

        $contexts = @(Get-AuthenticationContextList)
        If ($contexts.Count -eq 0) { Return $null }

        $published = @($contexts | Where-Object { $_.isAvailable -eq $true })
        If ($published.Count -eq 0) { Return $null }

        $policies = @(Get-ConditionalAccessPolicyList)

        # Only an enabled policy enforces a grant control. A disabled policy is inert, and a
        # report-only policy (state enabledForReportingButNotEnforced) evaluates without applying
        # its controls, so neither state makes a context enforced.
        $enforcedIds = [System.Collections.Generic.List[String]]::new()
        $inertIds = [System.Collections.Generic.List[String]]::new()
        Foreach ($policy in $policies) {
            $referenced = @($policy.conditions.applications.includeAuthenticationContextClassReferences | Where-Object { $_ })
            If ($referenced.Count -eq 0) { Continue }
            If ("$($policy.state)" -eq 'enabled') {
                Foreach ($ref in $referenced) { $enforcedIds.Add("$ref") }
            }
            Else {
                Foreach ($ref in $referenced) { $inertIds.Add("$ref") }
            }
        }

        $unenforced = @($published | Where-Object { @($enforcedIds) -notcontains "$($_.id)" })
        If ($unenforced.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()

        Foreach ($context in $unenforced) {
            $contextId = "$($context.id)"
            $inertOnly = (@($inertIds) -contains $contextId)
            $rows.Add([PSCustomObject]@{
                    Name  = "Unenforced authentication context: $($context.displayName) ($($contextId))"
                    Prop  = [PSCustomObject]@{
                        'Context ID'          = $contextId
                        'Display Name'        = "$($context.displayName)"
                        'Description'         = "$($context.description)"
                        'Published'           = 'True'
                        'Enforcing Policies'  = '0'
                        'Referenced By'       = if ($inertOnly) { 'Only a disabled or report-only Conditional Access policy, neither of which applies a grant control' } else { 'No Conditional Access policy references this context' }
                        'Effect'              = 'Microsoft documents that when no Conditional Access policy is assigned to an authentication context value, the claim can still be issued because all policy requirements are satisfied. A resource relying on this context for step-up is therefore not stepped up.'
                        'Consumers Evaluated' = 'No. The authentication context resource exposes no relationship naming the resources that consume it, so the consuming applications, SharePoint sites, sensitivity labels, and PIM role settings were not enumerated.'
                    }
                    State = ''
                }) | Out-Null
        }

        Foreach ($context in @($contexts | Where-Object { $_.isAvailable -ne $true })) {
            $rows.Add([PSCustomObject]@{
                    Name  = "Unpublished authentication context (inventory): $($context.displayName) ($($context.id))"
                    Prop  = [PSCustomObject]@{
                        'Context ID'   = "$($context.id)"
                        'Display Name' = "$($context.displayName)"
                        'Published'    = 'False'
                        'Effect'       = 'This context is not available for selection by a consuming resource, so it is inventory rather than a defect. It is listed so an unpublished context is not mistaken for an unenforced one.'
                    }
                    State = ''
                }) | Out-Null
        }

        $finding.AffectedObjects = $rows

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        If (Test-LicenseBlockedError -ErrorRecord $_) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - authentication context enforcement could not be evaluated'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Detail'          = "$($_.Exception.Message)"
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable Conditional Access and authentication context values, then re-run this inspector.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P1'
            Return $finding
        }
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

Return Inspect-CA_AuthenticationContextEnforcement
