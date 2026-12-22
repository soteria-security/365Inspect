$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-OWADLPMigrationReadiness {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Purview Data Loss Prevention' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Purview Data Loss Prevention'
                        'Recommendation'  = "Acquire $('Microsoft Purview Data Loss Prevention') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Purview Data Loss Prevention'
            Return $finding
        }
        $unsupportedPredicates = @(
            'HasSenderOverride','ExceptIfHasSenderOverride',
            'FromAddressContainsWords','ExceptIfFromAddressContainsWords',
            'FromAddressMatchesPatterns','ExceptIfFromAddressMatchesPatterns',
            'SenderDomainIs','ExceptIfSenderDomainIs',
            'SenderIPRanges','ExceptIfSenderIPRanges',
            'RecipientAddressContainsWords','ExceptIfRecipientAddressContainsWords',
            'RecipientAddressMatchesPatterns','ExceptIfRecipientAddressMatchesPatterns',
            'RecipientDomainIs','ExceptIfRecipientDomainIs',
            'ContentCharacterSetContainsWords','ExceptIfContentCharacterSetContainsWords',
            'DocumentIsPasswordProtected','ExceptIfDocumentIsPasswordProtected',
            'DocumentIsUnsupported','ExceptIfDocumentIsUnsupported',
            'ProcessingLimitExceeded','ExceptIfProcessingLimitExceeded',
            'AnyOfToHeaderMemberOf','ExceptIfAnyOfToHeaderMemberOf',
            'FromMemberOf','ExceptIfFromMemberOf'
        )

        $orgConfig = $null
        Try { $orgConfig = Get-OrganizationConfig -ErrorAction Stop } Catch { Return $null }
        $dlpViaDcsEnabled = $orgConfig.DlpViaDcsEnabled

        $policies = $null
        Try {
            $policies = @(Get-DlpCompliancePolicy -ErrorAction Stop | Where-Object {
                $_.Mode -eq 'Enable' -and ($_.ExchangeLocation -or $_.Workload -match 'Exchange')
            })
        } Catch { Return $null }

        if ($policies.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($policy in $policies) {
            $errorMark = $Error.Count
            Try {
                $rules = Get-DlpComplianceRule -Policy $policy.Name -ErrorAction Stop
                foreach ($rule in $rules) {
                    if ($rule.Disabled -eq $true) { continue }
                    $incompatible = [System.Collections.Generic.List[string]]::new()
                    foreach ($pred in $unsupportedPredicates) {
                        $propVal = $rule.PSObject.Properties[$pred]
                        if ($null -ne $propVal -and -not [string]::IsNullOrEmpty($propVal.Value)) {
                            $incompatible.Add($pred)
                        }
                    }
                    if ($incompatible.Count -gt 0) {
                        $rows.Add([PSCustomObject]@{
                            Name  = "$($policy.Name) / $($rule.Name)"
                            Prop  = [PSCustomObject]@{
                                'PolicyName'             = $policy.Name
                                'RuleName'               = $rule.Name
                                'DlpViaDcsEnabled'       = [string]$dlpViaDcsEnabled
                                'IncompatiblePredicates' = ($incompatible -join ', ')
                                'CurrentRisk'            = if ($dlpViaDcsEnabled) { 'ACTIVE GAP: these predicates are not evaluating in OWA now' } else { 'PENDING GAP: these predicates will stop evaluating when DlpViaDcsEnabled is set to True' }
                            }
                            State = ''
                        })
                    }
                }
            } Catch {
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                Continue
            }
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

Return Inspect-OWADLPMigrationReadiness
