$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKICryptographicStrength {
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

        $acceptedKeySizes = @('rsa2048', 'rsa3072', 'rsa4096')
        $acceptedHashes = @('sha256', 'sha384', 'sha512')

        $authorityRows = [System.Collections.Generic.List[object]]::new()
        $baselineRows = [System.Collections.Generic.List[object]]::new()

        ForEach ($authority in $pki.Authorities) {
            $keySize = "$($authority.certificateKeySize)"
            $hash = "$($authority.cloudCertificationAuthorityHashingAlgorithm)"
            $keySizeKnown = ($acceptedKeySizes -contains $keySize.ToLowerInvariant())
            $hashKnown = ($acceptedHashes -contains $hash.ToLowerInvariant())

            $row = [PSCustomObject]@{
                Name  = (Get-CloudPkiAuthorityLabel -Authority $authority)
                Prop  = [PSCustomObject]@{
                    'ObjectClass'                = 'Certification Authority'
                    'CertificationAuthorityId'   = (Get-CloudPkiValueOrDefault -Value $authority.id)
                    'CertificationAuthorityType' = (Get-CloudPkiValueOrDefault -Value $authority.cloudCertificationAuthorityType)
                    'CertificateKeySize'         = (Get-CloudPkiValueOrDefault -Value $keySize)
                    'HashingAlgorithm'           = (Get-CloudPkiValueOrDefault -Value $hash)
                    'KeyPlatform'                = (Get-CloudPkiValueOrDefault -Value $authority.keyPlatform)
                    'Thumbprint'                 = (Get-CloudPkiValueOrDefault -Value $authority.thumbprint)
                }
                State = ''
            }

            If (-not $keySizeKnown -or -not $hashKnown) { $authorityRows.Add($row) | Out-Null }
            ElseIf ($keySize.ToLowerInvariant() -eq 'rsa2048') { $baselineRows.Add($row) | Out-Null }
        }

        $scep = Get-CloudPkiScepProfiles -Authorities $pki.Issuing

        $weakHashRows = [System.Collections.Generic.List[object]]::new()
        $weakKeyRows = [System.Collections.Generic.List[object]]::new()
        $weakBothRows = [System.Collections.Generic.List[object]]::new()

        ForEach ($link in $scep.CloudPkiLinked) {
            $facts = Get-CloudPkiScepProfileFacts -Link $link
            $isWeakHash = ("$($facts.HashAlgorithm)" -match '(?i)^sha1$')
            $isWeakKey = ("$($facts.KeySize)" -match '(?i)^size1024$')
            If (-not $isWeakHash -and -not $isWeakKey) { Continue }

            $row = [PSCustomObject]@{
                Name  = "$($facts.DisplayName)"
                Prop  = [PSCustomObject]@{
                    'ObjectClass'                  = 'SCEP Certificate Profile'
                    'ProfileId'                    = (Get-CloudPkiValueOrDefault -Value $facts.Id)
                    'ProfileType'                  = (Get-CloudPkiValueOrDefault -Value $facts.OdataType)
                    'KeySize'                      = (Get-CloudPkiValueOrDefault -Value $facts.KeySize)
                    'HashAlgorithm'                = (Get-CloudPkiValueOrDefault -Value $facts.HashAlgorithm)
                    'BoundIssuingAuthority'        = (Get-CloudPkiValueOrDefault -Value $facts.AuthorityName)
                    'BoundIssuingAuthorityId'      = (Get-CloudPkiValueOrDefault -Value $facts.AuthorityId)
                    'AuthorityCertificateKeySize'  = (Get-CloudPkiValueOrDefault -Value $link.Authority.certificateKeySize)
                    'AuthorityHashingAlgorithm'    = (Get-CloudPkiValueOrDefault -Value $link.Authority.cloudCertificationAuthorityHashingAlgorithm)
                    'AuthorityMatchEvidence'       = (Get-CloudPkiValueOrDefault -Value $facts.MatchKind)
                }
                State = ''
            }

            If ($isWeakHash -and $isWeakKey) { $weakBothRows.Add($row) | Out-Null }
            ElseIf ($isWeakHash) { $weakHashRows.Add($row) | Out-Null }
            Else { $weakKeyRows.Add($row) | Out-Null }
        }

        $key = ''
        If ($weakBothRows.Count -gt 0) { $key = 'ScepWeakCrypto' }
        ElseIf ($weakHashRows.Count -gt 0) { $key = 'ScepWeakHash' }
        ElseIf ($weakKeyRows.Count -gt 0) { $key = 'ScepWeakKeySize' }
        ElseIf ($authorityRows.Count -gt 0) { $key = 'AuthorityAlgorithmUnknown' }
        ElseIf ($baselineRows.Count -gt 0) { $key = 'AuthorityBaselineStrength' }

        If ([string]::IsNullOrWhiteSpace($key)) { Return $null }

        ForEach ($row in $weakBothRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $weakHashRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $weakKeyRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $authorityRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        If ($key -eq 'AuthorityBaselineStrength') {
            ForEach ($row in $baselineRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        }

        If ($key -in @('AuthorityBaselineStrength')) { Return $null }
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

Return Inspect-CloudPKICryptographicStrength
