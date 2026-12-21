$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKIRevocationHygiene {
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

        $graphRoot = Get-CloudPkiGraphRoot

        $certificatesByAuthority = @{}
        $totalCertificates = 0
        ForEach ($authority in $pki.Authorities) {
            $certificates = @(Get-CloudPkiLeafCertificates -Authority $authority)
            If ($certificates.Count -eq 0) { Continue }
            $certificatesByAuthority["$($authority.id)"] = $certificates
            $totalCertificates += $certificates.Count
        }
        If ($totalCertificates -eq 0) { Return $null }

        $managedDeviceIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        ForEach ($device in @(Invoke-CloudPkiGraphGet -Uri "https://$graphRoot/beta/deviceManagement/managedDevices?`$select=id&`$top=999")) {
            If (-not [string]::IsNullOrWhiteSpace("$($device.id)")) { $managedDeviceIds.Add("$($device.id)") | Out-Null }
        }

        $userStateByUpn = @{}
        ForEach ($user in @(Invoke-CloudPkiGraphGet -Uri "https://$graphRoot/beta/users?`$select=id,userPrincipalName,accountEnabled&`$top=999")) {
            $upn = "$($user.userPrincipalName)"
            If ([string]::IsNullOrWhiteSpace($upn)) { Continue }
            $userStateByUpn[$upn.ToLowerInvariant()] = $user
        }

        $trustStore = Get-CloudPkiEntraTrustStore
        $cbaConfiguration = Get-CloudPkiCbaConfiguration
        $trust = Resolve-CloudPkiCbaTrust -Authorities $pki.Authorities -TrustStore $trustStore -CbaConfiguration $cbaConfiguration
        $trustedThumbprints = @($trust.TrustedAuthorities | ForEach-Object { "$($_.Authority.thumbprint)".ToUpperInvariant() })

        $orphanRows = [System.Collections.Generic.List[object]]::new()
        $orphanOnCbaTrustedAuthority = $false
        $expiredNotRevoked = 0
        $expiredTotal = 0

        ForEach ($authority in $pki.Authorities) {
            $authorityId = "$($authority.id)"
            If (-not $certificatesByAuthority.ContainsKey($authorityId)) { Continue }
            $authorityLabel = Get-CloudPkiAuthorityLabel -Authority $authority
            $thumbprint = "$($authority.thumbprint)".ToUpperInvariant()
            $isCbaTrusted = ($trustedThumbprints -contains $thumbprint -and -not [string]::IsNullOrWhiteSpace($thumbprint) -and $trust.CbaEnabled)

            ForEach ($certificate in $certificatesByAuthority[$authorityId]) {
                $status = "$($certificate.certificateStatus)"

                If ($status -match '(?i)^expired$') {
                    $expiredTotal++
                    If ($null -eq $certificate.revocationDateTime) { $expiredNotRevoked++ }
                    Continue
                }
                If ($status -notmatch '(?i)^active$') { Continue }

                $deviceId = "$($certificate.deviceId)"
                $deviceMissing = ((-not [string]::IsNullOrWhiteSpace($deviceId)) -and (-not $managedDeviceIds.Contains($deviceId)))

                $upn = "$($certificate.userPrincipalName)"
                $userState = 'Not applicable (userless device certificate)'
                $userMissing = $false
                If (-not [string]::IsNullOrWhiteSpace($upn)) {
                    $key = $upn.ToLowerInvariant()
                    If (-not $userStateByUpn.ContainsKey($key)) {
                        $userState = 'Absent from Microsoft Entra ID'
                        $userMissing = $true
                    }
                    ElseIf ($userStateByUpn[$key].accountEnabled -eq $false) {
                        $userState = 'Disabled in Microsoft Entra ID'
                        $userMissing = $true
                    }
                    Else {
                        $userState = 'Enabled'
                    }
                }

                If (-not $deviceMissing -and -not $userMissing) { Continue }

                $reasons = [System.Collections.Generic.List[string]]::new()
                If ($deviceMissing) { $reasons.Add('Managed device not present in Microsoft Intune') | Out-Null }
                If ($userMissing) { $reasons.Add($userState) | Out-Null }

                $orphanRows.Add([PSCustomObject]@{
                        Name  = "$(Get-CloudPkiValueOrDefault -Value $certificate.subjectName -Default 'Unnamed certificate') [$(Get-CloudPkiValueOrDefault -Value $certificate.serialNumber)]"
                        Prop  = [PSCustomObject]@{
                            'CertificateId'          = (Get-CloudPkiValueOrDefault -Value $certificate.id)
                            'SerialNumber'           = (Get-CloudPkiValueOrDefault -Value $certificate.serialNumber)
                            'Thumbprint'             = (Get-CloudPkiValueOrDefault -Value $certificate.thumbprint)
                            'CertificateStatus'      = (Get-CloudPkiValueOrDefault -Value $status)
                            'ValidityStartDateTime'  = (Get-CloudPkiValueOrDefault -Value $certificate.validityStartDateTime)
                            'ValidityEndDateTime'    = (Get-CloudPkiValueOrDefault -Value $certificate.validityEndDateTime)
                            'RevocationDateTime'     = (Get-CloudPkiValueOrDefault -Value $certificate.revocationDateTime -Default 'Never revoked')
                            'DeviceName'             = (Get-CloudPkiValueOrDefault -Value $certificate.deviceName)
                            'DeviceId'               = (Get-CloudPkiValueOrDefault -Value $deviceId)
                            'DevicePlatform'         = (Get-CloudPkiValueOrDefault -Value $certificate.devicePlatform)
                            'DevicePresentInIntune'  = $(If ([string]::IsNullOrWhiteSpace($deviceId)) { 'No device identifier recorded' } ElseIf ($deviceMissing) { 'False' } Else { 'True' })
                            'UserPrincipalName'      = (Get-CloudPkiValueOrDefault -Value $upn -Default 'None (userless device certificate)')
                            'IntuneUserId'           = (Get-CloudPkiValueOrDefault -Value $certificate.userId)
                            'DirectoryAccountState'  = $userState
                            'IssuingAuthority'       = $authorityLabel
                            'IssuingAuthorityId'     = (Get-CloudPkiValueOrDefault -Value $authorityId)
                            'AuthorityTrustedForEntraCBA' = $(If ($isCbaTrusted) { 'True' } Else { 'False' })
                            'CrlDistributionPointUrl' = (Get-CloudPkiValueOrDefault -Value $certificate.crlDistributionPointUrl)
                            'OrphanReason'           = ($reasons -join '; ')
                        }
                        State = ''
                    }) | Out-Null

                If ($isCbaTrusted) { $orphanOnCbaTrustedAuthority = $true }
            }
        }

        $key = ''
        If ($orphanRows.Count -gt 0 -and $orphanOnCbaTrustedAuthority) { $key = 'OrphanedActiveCertificatesCbaTrusted' }
        ElseIf ($orphanRows.Count -gt 0) { $key = 'OrphanedActiveCertificates' }
        ElseIf ($expiredNotRevoked -gt 0) { $key = 'ExpiredNotRevoked' }

        If ([string]::IsNullOrWhiteSpace($key)) { Return $null }

        If ($key -eq 'ExpiredNotRevoked') {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Expired Cloud PKI leaf certificates never revoked'
                    Prop  = [PSCustomObject]@{
                        'TotalLeafCertificatesEvaluated' = $totalCertificates
                        'ExpiredCertificates'            = $expiredTotal
                        'ExpiredWithNullRevocationDate'  = $expiredNotRevoked
                        'ActiveCertificatesOrphaned'     = 0
                        'Interpretation'                 = 'Reported as renewal health inventory. An expired certificate already fails the validity check at every relying party, so revocation adds no access control benefit.'
                    }
                    State = ''
                }) | Out-Null
        }
        Else {
            ForEach ($row in $orphanRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        }

        If ($key -eq 'Unlicensed') { Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Cloud PKI'; Return $finding }
        If ($key -in @('ExpiredNotRevoked')) { Return $null }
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

Return Inspect-CloudPKIRevocationHygiene
