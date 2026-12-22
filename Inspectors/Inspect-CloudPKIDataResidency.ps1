$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKIDataResidency {
    Try {
        $pki = Get-CloudPkiAuthorities

        If ($pki.State -eq 'Unlicensed') {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Cloud PKI'
                        'GraphResponse'   = (Get-CloudPkiValueOrDefault -Value $pki.Detail)
                        'Recommendation'  = 'Confirm the data residency position before acquiring Microsoft Intune Suite or the standalone Microsoft Cloud PKI add-on.'
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Cloud PKI'
            Return $finding
        }

        If ($pki.State -ne 'Present') { Return $null }

        $leafCertificateTotal = 0
        ForEach ($authority in $pki.Authorities) {
            $leafCertificateTotal += @(Get-CloudPkiLeafCertificates -Authority $authority).Count
        }

        ForEach ($authority in $pki.Authorities) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = (Get-CloudPkiAuthorityLabel -Authority $authority)
                    Prop  = [PSCustomObject]@{
                        'CertificationAuthorityId'     = (Get-CloudPkiValueOrDefault -Value $authority.id)
                        'CertificationAuthorityType'   = (Get-CloudPkiValueOrDefault -Value $authority.cloudCertificationAuthorityType)
                        'GeographicRegionReported'     = (Get-CloudPkiValueOrDefault -Value $authority.geographicRegion -Default 'Not reported by Microsoft Graph')
                        'KeyPlatform'                  = (Get-CloudPkiValueOrDefault -Value $authority.keyPlatform)
                        'CertificationAuthorityStatus' = (Get-CloudPkiValueOrDefault -Value $authority.certificationAuthorityStatus)
                        'CreatedDateTime'              = (Get-CloudPkiValueOrDefault -Value $authority.createdDateTime)
                        'DataResidencyOptionAvailable' = 'False (Microsoft: a data residency option is currently not available to customers using Cloud PKI)'
                        'IssuedLeafCertificatesInTenant' = $leafCertificateTotal
                        'PersonalDataHeldByService'    = 'Certification authority metadata, Microsoft-managed signing and encryption keys, and the issued leaf certificate inventory including device names, user principal names, and certificate subject names.'
                    }
                    State = ''
                }) | Out-Null
        }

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

Return Inspect-CloudPKIDataResidency
