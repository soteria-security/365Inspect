$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKIKeyPlatform {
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

        $trustStore = Get-CloudPkiEntraTrustStore
        $cbaConfiguration = Get-CloudPkiCbaConfiguration
        $trust = Resolve-CloudPkiCbaTrust -Authorities $pki.Authorities -TrustStore $trustStore -CbaConfiguration $cbaConfiguration

        $trustedThumbprints = @($trust.TrustedAuthorities | ForEach-Object { "$($_.Authority.thumbprint)".ToUpperInvariant() })

        $softwareBacked = [System.Collections.Generic.List[object]]::new()
        $unknownPlatform = [System.Collections.Generic.List[object]]::new()
        $cbaTrustedSoftware = $false

        ForEach ($authority in $pki.Authorities) {
            $platform = "$($authority.keyPlatform)"
            If ($platform -match '(?i)^hardwareSecurityModule$') { Continue }

            $thumbprint = "$($authority.thumbprint)".ToUpperInvariant()
            $isInTrustStore = ($trustedThumbprints -contains $thumbprint -and -not [string]::IsNullOrWhiteSpace($thumbprint))
            $isCbaTrusted = ($isInTrustStore -and $trust.CbaEnabled)

            $row = [PSCustomObject]@{
                Name  = (Get-CloudPkiAuthorityLabel -Authority $authority)
                Prop  = [PSCustomObject]@{
                    'CertificationAuthorityId'   = (Get-CloudPkiValueOrDefault -Value $authority.id)
                    'CertificationAuthorityType' = (Get-CloudPkiValueOrDefault -Value $authority.cloudCertificationAuthorityType)
                    'KeyPlatform'                = (Get-CloudPkiValueOrDefault -Value $platform)
                    'CertificateKeySize'         = (Get-CloudPkiValueOrDefault -Value $authority.certificateKeySize)
                    'HashingAlgorithm'           = (Get-CloudPkiValueOrDefault -Value $authority.cloudCertificationAuthorityHashingAlgorithm)
                    'CommonName'                 = (Get-CloudPkiValueOrDefault -Value $authority.commonName)
                    'Thumbprint'                 = (Get-CloudPkiValueOrDefault -Value $authority.thumbprint)
                    'CreatedDateTime'            = (Get-CloudPkiValueOrDefault -Value $authority.createdDateTime)
                    'ValidityEndDateTime'        = (Get-CloudPkiValueOrDefault -Value $authority.validityEndDateTime)
                    'CertificationAuthorityStatus' = (Get-CloudPkiValueOrDefault -Value $authority.certificationAuthorityStatus)
                    'PresentInEntraCBATrustStore' = $(If ($isInTrustStore) { 'True' } Else { 'False' })
                    'LiveEntraCBAPath'           = $(If ($isCbaTrusted) { 'True' } Else { 'False' })
                    'EntraCBAState'              = (Get-CloudPkiValueOrDefault -Value $trust.CbaState)
                }
                State = ''
            }

            If ($platform -match '(?i)^software$') {
                $softwareBacked.Add($row) | Out-Null
                If ($isCbaTrusted) { $cbaTrustedSoftware = $true }
            }
            Else {
                $unknownPlatform.Add($row) | Out-Null
            }
        }

        If ($softwareBacked.Count -eq 0 -and $unknownPlatform.Count -eq 0) { Return $null }

        ForEach ($row in $softwareBacked) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $unknownPlatform) { $finding.AffectedObjects.Add($row) | Out-Null }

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

Return Inspect-CloudPKIKeyPlatform
