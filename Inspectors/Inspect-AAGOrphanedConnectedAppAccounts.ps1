$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-AAGOrphanedConnectedAppAccounts {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding definitions
        # declare, resolved through the shared rule table rather than a token comparison kept here. One
        # vocabulary, one place to correct a rule, and the catalog is read once per run.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID Governance' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Application Access Governance: Orphaned or Local Connected-App Accounts'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID Governance'
                        'Recommendation'  = 'Acquire Microsoft Entra ID Governance or Microsoft Entra Suite to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID Governance'
            Return $finding
        }

        $correlations = [System.Collections.Generic.List[Object]]::new()
        $uri = "https://$($global:graphURI)/beta/reports/correlations"
        While ($uri) {
            $q = Invoke-GraphRequest -Method GET -Uri $uri
            If ($null -ne $q.Value) { $correlations.AddRange([Object[]]@($q.Value)) }
            $uri = $q.'@odata.nextLink'
        }

        If ($correlations.Count -eq 0) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'No Account Discovery Runs Found'
                    Prop  = [PSCustomObject]@{
                        'CorrelationReports'  = '0'
                        'Meaning'             = 'Account Discovery has not been run for any connected application, so local, unassigned, and orphaned accounts cannot be enumerated.'
                        'Action'              = 'Run Discover identities on each supported connected application in the Microsoft Entra admin center under Identity, Applications, Enterprise applications, Provisioning, then re-run this inspector.'
                        'Prerequisite'        = 'Discovery requires a single direct matching attribute in the provisioning attribute mappings. Expression-based transformations are not supported, and only the first matching attribute is used.'
                        'Assessment Coverage' = 'Not assessed. Absence of discovery data is not evidence that no orphaned accounts exist.'
                    }
                    State = ''
                })
            Return $finding
        }

        $orphanRows = [System.Collections.Generic.List[Object]]::new()
        $unassignedRows = [System.Collections.Generic.List[Object]]::new()
        $partialRead = $false

        foreach ($corr in $correlations) {
            $identities = [System.Collections.Generic.List[Object]]::new()
            $errorMark = $Error.Count
            Try {
                $iUri = "https://$($global:graphURI)/beta/reports/correlations/$($corr.id)/identities"
                While ($iUri) {
                    $iq = Invoke-GraphRequest -Method GET -Uri $iUri
                    If ($null -ne $iq.Value) { $identities.AddRange([Object[]]@($iq.Value)) }
                    $iUri = $iq.'@odata.nextLink'
                }
            }
            Catch {
                $partialRead = $true
                Write-Warning "Inspect-AAGOrphanedConnectedAppAccounts: could not read identities for correlation report $($corr.id) - $($_.Exception.Message)"
                Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                Continue
            }

            $appName = "$($corr.servicePrincipal.displayName)"
            If ([string]::IsNullOrWhiteSpace($appName)) { $appName = "Correlation report $($corr.id)" }

            foreach ($ci in $identities) {
                $status = "$($ci.status)"
                $hasError = -not [string]::IsNullOrWhiteSpace("$($ci.error.code)")
                $hasTarget = (-not [string]::IsNullOrWhiteSpace("$($ci.targetIdentity.anchor.value)")) -or
                             (-not [string]::IsNullOrWhiteSpace("$($ci.targetIdentity.identityType)"))

                # correlatedIdentity.status is the authoritative classification:
                # uncorrelated | correlatedNotAssigned | correlatedAssigned | failToCorrelate.
                # The anchor/error heuristic is retained only for records that report no status,
                # so an unrecognized future value degrades to reporting rather than silence.
                $bucket = switch -Regex ($status) {
                    '^(?i)correlatedAssigned$' { 'assigned'; break }
                    '^(?i)correlatedNotAssigned$' { 'unassigned'; break }
                    '^(?i)(uncorrelated|failToCorrelate)$' { 'orphan'; break }
                    default { if ($hasTarget -and -not $hasError) { 'assigned' } else { 'orphan' } }
                }

                If ($bucket -eq 'assigned') { continue }

                $accountName = "$($ci.sourceIdentity.anchor.value)"
                If ([string]::IsNullOrWhiteSpace($accountName)) { $accountName = "$($ci.sourceIdentity.matchingProperty.value)" }
                If ([string]::IsNullOrWhiteSpace($accountName)) { $accountName = "Account $($ci.id)" }

                $row = [PSCustomObject]@{
                    Name  = $accountName
                    Prop  = [PSCustomObject]@{
                        'Issue'              = If ($bucket -eq 'unassigned') { 'Matched an Entra identity but is not assigned to the enterprise application' } Else { 'No Entra identity correlated, or correlation failed' }
                        'ConnectedApp'       = $appName
                        'CorrelationStatus'  = If ([string]::IsNullOrWhiteSpace($status)) { 'Unknown' } Else { $status }
                        'SourceIdentityType' = If ([string]::IsNullOrWhiteSpace("$($ci.sourceIdentity.identityType)")) { 'Unknown' } Else { "$($ci.sourceIdentity.identityType)" }
                        'MatchedOn'          = If ([string]::IsNullOrWhiteSpace("$($ci.sourceIdentity.matchingProperty.name)")) { 'Not matched' } Else { "$($ci.sourceIdentity.matchingProperty.name)" }
                        'TargetIdentity'     = If ($hasTarget) { "$($ci.targetIdentity.anchor.value)" } Else { 'None - no Entra identity correlated' }
                        'CorrelationError'   = If ($hasError) { "$($ci.error.code): $($ci.error.message)" } Else { 'None' }
                        'CorrelatedOn'       = If ([string]::IsNullOrWhiteSpace("$($ci.correlatedDateTime)")) { 'Unknown' } Else { "$($ci.correlatedDateTime)" }
                        'Recommendation'     = If ($bucket -eq 'unassigned') { 'Assign this user to the enterprise application so the provisioning service manages the account, or remove the account from the application if the access is not intended.' } Else { 'Link this account to an Entra identity, remove it from the connected application, or document an explicit break-glass exception.' }
                    }
                    State = ''
                }

                If ($bucket -eq 'unassigned') { $unassignedRows.Add($row) } Else { $orphanRows.Add($row) }
            }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()

        If ($orphanRows.Count -gt 0) {
            $rows.AddRange($orphanRows)
            If ($unassignedRows.Count -gt 0) {
                $rows.Add([PSCustomObject]@{
                        Name  = 'Unassigned Users Also Present'
                        Prop  = [PSCustomObject]@{
                            'UnassignedAccountCount' = [string]$unassignedRows.Count
                            'Meaning'                = 'These accounts match an Entra identity but that identity is not assigned to the enterprise application, so the provisioning service does not manage them.'
                            'Action'                 = 'Assign the matching users to the enterprise application, or remove the accounts from the application. They are summarized here rather than listed individually so the unlinked accounts above remain legible.'
                        }
                        State = ''
                    })
            }
        }
        ElseIf ($unassignedRows.Count -gt 0) {
            $rows.AddRange($unassignedRows)
        }

        If ($partialRead -and $rows.Count -gt 0) {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Partial Coverage Warning'
                    Prop  = [PSCustomObject]@{
                        'Meaning'             = 'One or more correlation reports could not be read, so this list may be incomplete.'
                        'Action'              = 'Review the assessment error log and re-run this inspector once the underlying failures are resolved.'
                        'Assessment Coverage' = 'Partial.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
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

Return Inspect-AAGOrphanedConnectedAppAccounts
