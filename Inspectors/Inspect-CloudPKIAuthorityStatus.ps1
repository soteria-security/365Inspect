$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKIAuthorityStatus {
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

        $inactive = @($pki.Authorities | Where-Object { "$($_.certificationAuthorityStatus)" -notmatch '(?i)^active$' })
        If ($inactive.Count -eq 0) { Return $null }

        $scep = Get-CloudPkiScepProfiles -Authorities $pki.Authorities

        $terminalRows = [System.Collections.Generic.List[object]]::new()
        $referencedRows = [System.Collections.Generic.List[object]]::new()
        $unreferencedRows = [System.Collections.Generic.List[object]]::new()

        ForEach ($authority in $inactive) {
            $status = "$($authority.certificationAuthorityStatus)"
            $links = @($scep.CloudPkiLinked | Where-Object { "$($_.Authority.id)" -eq "$($authority.id)" })
            $referencingProfiles = @($links | ForEach-Object { "$($_.Profile.displayName) [$($_.Profile.id)]" })

            $row = [PSCustomObject]@{
                Name  = (Get-CloudPkiAuthorityLabel -Authority $authority)
                Prop  = [PSCustomObject]@{
                    'CertificationAuthorityId'     = (Get-CloudPkiValueOrDefault -Value $authority.id)
                    'CertificationAuthorityType'   = (Get-CloudPkiValueOrDefault -Value $authority.cloudCertificationAuthorityType)
                    'CertificationAuthorityStatus' = (Get-CloudPkiValueOrDefault -Value $status)
                    'ScepServerUrl'                = (Get-CloudPkiValueOrDefault -Value $authority.scepServerUrl -Default 'None (not an issuing authority)')
                    'ValidityEndDateTime'          = (Get-CloudPkiValueOrDefault -Value $authority.validityEndDateTime)
                    'LastModifiedDateTime'         = (Get-CloudPkiValueOrDefault -Value $authority.lastModifiedDateTime)
                    'Thumbprint'                   = (Get-CloudPkiValueOrDefault -Value $authority.thumbprint)
                    'ReferencingScepProfileCount'  = $referencingProfiles.Count
                    'ReferencingScepProfiles'      = (Get-CloudPkiValueOrDefault -Value $referencingProfiles -Default 'None')
                }
                State = ''
            }

            If ($referencingProfiles.Count -eq 0) { $unreferencedRows.Add($row) | Out-Null }
            ElseIf ($status -match '(?i)^(revoked|expired)$') { $terminalRows.Add($row) | Out-Null }
            Else { $referencedRows.Add($row) | Out-Null }
        }

        $key = ''
        If ($terminalRows.Count -gt 0) { $key = 'RevokedAuthorityReferenced' }
        ElseIf ($referencedRows.Count -gt 0) { $key = 'InactiveAuthorityReferenced' }
        ElseIf ($unreferencedRows.Count -gt 0) { $key = 'InactiveAuthorityUnreferenced' }

        If ([string]::IsNullOrWhiteSpace($key)) { Return $null }

        ForEach ($row in $terminalRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $referencedRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $unreferencedRows) { $finding.AffectedObjects.Add($row) | Out-Null }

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

Return Inspect-CloudPKIAuthorityStatus
