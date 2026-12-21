$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKIExtendedKeyUsage {
    Try {
        # SOTERIA-VERIFIED 2026-10-21: the Intune service rejects a deviceManagement read on a
        # tenant with no Intune entitlement, and the refusal arrives as a Graph 401 wrapping an
        # Intune "Forbidden" body carrying no licence wording, so Test-LicenseBlockedError cannot
        # classify it and the inspector surfaced as Errored and dropped out of the score. The
        # catalogue answers the licensing question before the call, which a 401 cannot: widening
        # the classifier instead would mask a genuine missing permission.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Cloud PKI' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Cloud PKI'
                        'Recommendation'  = "Acquire $('Microsoft Cloud PKI') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Cloud PKI'
            Return $finding
        }

        $pki = Get-CloudPkiAuthorities

        If ($pki.State -eq 'Unlicensed') {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Cloud PKI'
                        'GraphResponse'   = (Get-CloudPkiValueOrDefault -Value $pki.Detail)
                        'Recommendation'  = 'Acquire Microsoft Intune Suite or the standalone Microsoft Cloud PKI add-on, then re-run this inspector.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Cloud PKI'
            Return $finding
        }

        If ($pki.State -ne 'Present') { Return $null }

        $trustStore = Get-CloudPkiEntraTrustStore
        $cbaConfiguration = Get-CloudPkiCbaConfiguration
        $trust = Resolve-CloudPkiCbaTrust -Authorities $pki.Authorities -TrustStore $trustStore -CbaConfiguration $cbaConfiguration
        $trustedThumbprints = @($trust.TrustedAuthorities | ForEach-Object { "$($_.Authority.thumbprint)".ToUpperInvariant() })

        $anyPurposeRows = [System.Collections.Generic.List[object]]::new()
        $unconstrainedRows = [System.Collections.Generic.List[object]]::new()
        $anyPurposeCbaTrusted = $false

        ForEach ($authority in $pki.Authorities) {
            $usages = @($authority.extendedKeyUsages)
            $oids = @($usages | ForEach-Object { "$($_.objectIdentifier)".Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $names = @($usages | ForEach-Object { "$($_.name)".Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

            If ($usages.Count -eq 0) {
                $direct = $null
                $errorMark = $Error.Count
                Try {
                    $direct = Invoke-MgGraphRequest -Method GET -Uri "https://$(Get-CloudPkiGraphRoot)/beta/deviceManagement/cloudCertificationAuthority/$($authority.id)"
                }
                Catch {
                    Write-Verbose "Inspect-CloudPKIExtendedKeyUsage: direct read of $($authority.id) unavailable; relying on the collection response."
                    While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                }
                If ($null -ne $direct) {
                    $usages = @($direct.extendedKeyUsages)
                    $oids = @($usages | ForEach-Object { "$($_.objectIdentifier)".Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                    $names = @($usages | ForEach-Object { "$($_.name)".Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                }
            }

            $hasAnyPurpose = ($oids -contains $script:CloudPkiAnyPurposeOid)
            $isUnconstrained = ($oids.Count -eq 0)
            If (-not $hasAnyPurpose -and -not $isUnconstrained) { Continue }

            $thumbprint = "$($authority.thumbprint)".ToUpperInvariant()
            $isCbaTrusted = ($trustedThumbprints -contains $thumbprint -and -not [string]::IsNullOrWhiteSpace($thumbprint))

            $row = [PSCustomObject]@{
                Name  = (Get-CloudPkiAuthorityLabel -Authority $authority)
                Prop  = [PSCustomObject]@{
                    'CertificationAuthorityId'     = (Get-CloudPkiValueOrDefault -Value $authority.id)
                    'CertificationAuthorityType'   = (Get-CloudPkiValueOrDefault -Value $authority.cloudCertificationAuthorityType)
                    'ExtendedKeyUsageOids'         = (Get-CloudPkiValueOrDefault -Value $oids -Default 'None returned')
                    'ExtendedKeyUsageNames'        = (Get-CloudPkiValueOrDefault -Value $names -Default 'None returned')
                    'CarriesAnyPurpose'            = $(If ($hasAnyPurpose) { "True ($($script:CloudPkiAnyPurposeOid))" } Else { 'False' })
                    'ExtendedKeyUsageCount'        = $oids.Count
                    'CommonName'                   = (Get-CloudPkiValueOrDefault -Value $authority.commonName)
                    'Thumbprint'                   = (Get-CloudPkiValueOrDefault -Value $authority.thumbprint)
                    'CertificationAuthorityStatus' = (Get-CloudPkiValueOrDefault -Value $authority.certificationAuthorityStatus)
                    'TrustedForEntraCBA'           = $(If ($isCbaTrusted) { 'True' } Else { 'False' })
                    'EntraCBAState'                = (Get-CloudPkiValueOrDefault -Value $trust.CbaState)
                }
                State = ''
            }

            If ($hasAnyPurpose) {
                $anyPurposeRows.Add($row) | Out-Null
                If ($isCbaTrusted -and $trust.CbaEnabled) { $anyPurposeCbaTrusted = $true }
            }
            Else {
                $unconstrainedRows.Add($row) | Out-Null
            }
        }

        If ($anyPurposeRows.Count -eq 0 -and $unconstrainedRows.Count -eq 0) { Return $null }

        ForEach ($row in $anyPurposeRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $unconstrainedRows) { $finding.AffectedObjects.Add($row) | Out-Null }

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

Return Inspect-CloudPKIExtendedKeyUsage
