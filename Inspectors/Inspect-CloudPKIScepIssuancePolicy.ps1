$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKIScepIssuancePolicy {
    Try {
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

        $scep = Get-CloudPkiScepProfiles -Authorities $pki.Issuing
        If (@($scep.CloudPkiLinked).Count -eq 0) { Return $null }

        $trustStore = Get-CloudPkiEntraTrustStore
        $cbaConfiguration = Get-CloudPkiCbaConfiguration
        $trust = Resolve-CloudPkiCbaTrust -Authorities $pki.Authorities -TrustStore $trustStore -CbaConfiguration $cbaConfiguration
        $trustedThumbprints = @($trust.TrustedAuthorities | ForEach-Object { "$($_.Authority.thumbprint)".ToUpperInvariant() })

        $lowAffinityFields = @($trust.LowAffinityBindings | ForEach-Object { "$($_.x509CertificateField)" })
        $affinityEnforcedHigh = ($trust.DefaultAffinity -eq 'high')

        $spoofableCbaRows = [System.Collections.Generic.List[object]]::new()
        $identityCbaRows = [System.Collections.Generic.List[object]]::new()
        $spoofableLatentRows = [System.Collections.Generic.List[object]]::new()
        $identityLatentRows = [System.Collections.Generic.List[object]]::new()

        ForEach ($link in $scep.CloudPkiLinked) {
            $facts = Get-CloudPkiScepProfileFacts -Link $link

            $emittedFields = [System.Collections.Generic.List[string]]::new()
            $emittedFields.Add('Subject') | Out-Null
            $emittedFields.Add('IssuerAndSubject') | Out-Null
            If ("$($facts.SubjectAlternativeNameType)" -match '(?i)userPrincipalName' -or "$($facts.SubjectAlternativeNameFormat)" -match '(?i)\{\{\s*UserPrincipalName\s*\}\}') {
                $emittedFields.Add('PrincipalName') | Out-Null
            }
            If ("$($facts.SubjectAlternativeNameType)" -match '(?i)emailAddress' -or "$($facts.SubjectAlternativeNameFormat)" -match '(?i)\{\{\s*EmailAddress\s*\}\}') {
                $emittedFields.Add('RFC822Name') | Out-Null
            }
            ForEach ($custom in @($facts.CustomSubjectAlternativeNames)) {
                If ("$($custom.sanType)" -match '(?i)userPrincipalName') { $emittedFields.Add('PrincipalName') | Out-Null }
                If ("$($custom.sanType)" -match '(?i)emailAddress') { $emittedFields.Add('RFC822Name') | Out-Null }
            }

            $consumedFields = @($emittedFields | Sort-Object -Unique | Where-Object { $lowAffinityFields -contains $_ })
            $hasSpoofable = (@($facts.SpoofableVariables).Count -gt 0)

            $thumbprint = "$($link.Authority.thumbprint)".ToUpperInvariant()
            $isCbaTrusted = ($trustedThumbprints -contains $thumbprint -and -not [string]::IsNullOrWhiteSpace($thumbprint))
            $isLiveCbaPath = ($isCbaTrusted -and $trust.CbaEnabled -and -not $affinityEnforcedHigh -and $consumedFields.Count -gt 0)
            $isLatentCbaPath = ($consumedFields.Count -gt 0 -and -not $isLiveCbaPath)

            If (-not $hasSpoofable -and $consumedFields.Count -eq 0) { Continue }

            $row = [PSCustomObject]@{
                Name  = "$($facts.DisplayName)"
                Prop  = [PSCustomObject]@{
                    'ProfileId'                       = (Get-CloudPkiValueOrDefault -Value $facts.Id)
                    'ProfileType'                     = (Get-CloudPkiValueOrDefault -Value $facts.OdataType)
                    'BoundIssuingAuthority'           = (Get-CloudPkiValueOrDefault -Value $facts.AuthorityName)
                    'BoundIssuingAuthorityId'         = (Get-CloudPkiValueOrDefault -Value $facts.AuthorityId)
                    'AuthorityMatchEvidence'          = (Get-CloudPkiValueOrDefault -Value $facts.MatchKind)
                    'SubjectNameFormat'               = (Get-CloudPkiValueOrDefault -Value $facts.SubjectNameFormat)
                    'SubjectAlternativeNameType'      = (Get-CloudPkiValueOrDefault -Value $facts.SubjectAlternativeNameType)
                    'SubjectAlternativeNameFormat'    = (Get-CloudPkiValueOrDefault -Value $facts.SubjectAlternativeNameFormat)
                    'CertificateStore'                = (Get-CloudPkiValueOrDefault -Value $facts.CertificateStore)
                    'KeyStorageProvider'              = (Get-CloudPkiValueOrDefault -Value $facts.KeyStorageProvider)
                    'PrivateKeyExportableRisk'        = $(If ($facts.UsesSoftwareKsp) { 'Software key storage provider permitted' } Else { 'Not indicated' })
                    'ExtendedKeyUsageOids'            = (Get-CloudPkiValueOrDefault -Value $facts.ExtendedKeyUsageOids -Default 'None returned')
                    'SpoofableSubjectVariables'       = (Get-CloudPkiValueOrDefault -Value $facts.SpoofableVariables -Default 'None')
                    'FieldsConsumedByLowAffinityCBA'  = (Get-CloudPkiValueOrDefault -Value $consumedFields -Default 'None')
                    'AuthorityTrustedForEntraCBA'     = $(If ($isCbaTrusted) { 'True' } Else { 'False' })
                    'EntraCBAState'                   = (Get-CloudPkiValueOrDefault -Value $trust.CbaState)
                    'TenantRequiredAffinityBinding'   = (Get-CloudPkiValueOrDefault -Value $trust.DefaultAffinity)
                    'TenantDefaultAuthenticationMode' = (Get-CloudPkiValueOrDefault -Value $trust.DefaultMode)
                }
                State = ''
            }

            If ($hasSpoofable -and $isLiveCbaPath) { $spoofableCbaRows.Add($row) | Out-Null }
            ElseIf ($isLiveCbaPath) { $identityCbaRows.Add($row) | Out-Null }
            ElseIf ($hasSpoofable) { $spoofableLatentRows.Add($row) | Out-Null }
            ElseIf ($isLatentCbaPath) { $identityLatentRows.Add($row) | Out-Null }
        }

        $key = ''
        If ($spoofableCbaRows.Count -gt 0) { $key = 'SpoofableIdentityCbaTrusted' }
        ElseIf ($identityCbaRows.Count -gt 0) { $key = 'IdentityBindingCbaTrusted' }
        ElseIf ($spoofableLatentRows.Count -gt 0) { $key = 'SpoofableIdentityLatent' }
        ElseIf ($identityLatentRows.Count -gt 0) { $key = 'IdentityBindingLatent' }

        If ([string]::IsNullOrWhiteSpace($key)) { Return $null }

        ForEach ($row in $spoofableCbaRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $identityCbaRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $spoofableLatentRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $identityLatentRows) { $finding.AffectedObjects.Add($row) | Out-Null }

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

Return Inspect-CloudPKIScepIssuancePolicy
