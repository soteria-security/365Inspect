$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKIValidityPeriods {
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

        $longLeafThresholdDays = 365
        $shortLeafThresholdDays = 5
        $now = (Get-Date).ToUniversalTime()

        $authorityById = @{}
        ForEach ($authority in $pki.Authorities) {
            If (-not [string]::IsNullOrWhiteSpace("$($authority.id)")) { $authorityById["$($authority.id)"] = $authority }
        }

        $chainRows = [System.Collections.Generic.List[object]]::new()
        ForEach ($authority in $pki.Issuing) {
            $issuerId = "$($authority.certificationAuthorityIssuerId)"
            If ([string]::IsNullOrWhiteSpace($issuerId) -or -not $authorityById.ContainsKey($issuerId)) { Continue }
            $parent = $authorityById[$issuerId]

            $childEnd = $null
            $parentEnd = $null
            $errorMark = $Error.Count
            If ($null -ne $authority.validityEndDateTime) { Try { $childEnd = [datetime]$authority.validityEndDateTime } Catch { $childEnd = $null } }
            If ($null -ne $parent.validityEndDateTime) { Try { $parentEnd = [datetime]$parent.validityEndDateTime } Catch { $parentEnd = $null } }
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            If ($null -eq $childEnd -or $null -eq $parentEnd) { Continue }
            If ($childEnd -le $parentEnd) { Continue }

            $chainRows.Add([PSCustomObject]@{
                    Name  = (Get-CloudPkiAuthorityLabel -Authority $authority)
                    Prop  = [PSCustomObject]@{
                        'ObjectClass'                = 'Certification Authority'
                        'CertificationAuthorityId'   = (Get-CloudPkiValueOrDefault -Value $authority.id)
                        'CertificationAuthorityType' = (Get-CloudPkiValueOrDefault -Value $authority.cloudCertificationAuthorityType)
                        'IssuingValidityEnd'         = $childEnd.ToString('u')
                        'IssuingValidityPeriodYears' = (Get-CloudPkiValueOrDefault -Value $authority.validityPeriodInYears)
                        'AnchoringRootAuthority'     = (Get-CloudPkiAuthorityLabel -Authority $parent)
                        'AnchoringRootAuthorityId'   = (Get-CloudPkiValueOrDefault -Value $parent.id)
                        'RootValidityEnd'            = $parentEnd.ToString('u')
                        'DaysIssuingOutlivesRoot'    = [int]([Math]::Round(($childEnd - $parentEnd).TotalDays))
                    }
                    State = ''
                }) | Out-Null
        }

        $scep = Get-CloudPkiScepProfiles -Authorities $pki.Issuing

        $exceedsRemainingRows = [System.Collections.Generic.List[object]]::new()
        $longLeafRows = [System.Collections.Generic.List[object]]::new()
        $shortLeafRows = [System.Collections.Generic.List[object]]::new()

        ForEach ($link in $scep.CloudPkiLinked) {
            $facts = Get-CloudPkiScepProfileFacts -Link $link
            $leafDays = ConvertTo-CloudPkiValidityDays -Value $facts.ValidityValue -Scale $facts.ValidityScale
            If ($null -eq $leafDays) { Continue }

            $authorityEnd = $null
            $errorMark2 = $Error.Count
            If ($null -ne $link.Authority.validityEndDateTime) { Try { $authorityEnd = [datetime]$link.Authority.validityEndDateTime } Catch { $authorityEnd = $null } }
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
            $authorityRemainingDays = $null
            If ($null -ne $authorityEnd) { $authorityRemainingDays = [int]([Math]::Round(($authorityEnd.ToUniversalTime() - $now).TotalDays)) }

            $row = [PSCustomObject]@{
                Name  = "$($facts.DisplayName)"
                Prop  = [PSCustomObject]@{
                    'ObjectClass'                    = 'SCEP Certificate Profile'
                    'ProfileId'                      = (Get-CloudPkiValueOrDefault -Value $facts.Id)
                    'ProfileType'                    = (Get-CloudPkiValueOrDefault -Value $facts.OdataType)
                    'CertificateValidityPeriod'      = "$(Get-CloudPkiValueOrDefault -Value $facts.ValidityValue) $(Get-CloudPkiValueOrDefault -Value $facts.ValidityScale)"
                    'CertificateValidityDays'        = $leafDays
                    'RenewalThresholdPercentage'     = (Get-CloudPkiValueOrDefault -Value $facts.RenewalThreshold)
                    'BoundIssuingAuthority'          = (Get-CloudPkiValueOrDefault -Value $facts.AuthorityName)
                    'BoundIssuingAuthorityId'        = (Get-CloudPkiValueOrDefault -Value $facts.AuthorityId)
                    'AuthorityValidityEnd'           = (Get-CloudPkiValueOrDefault -Value $(If ($null -ne $authorityEnd) { $authorityEnd.ToString('u') } Else { $null }))
                    'AuthorityRemainingDays'         = (Get-CloudPkiValueOrDefault -Value $authorityRemainingDays)
                    'AuthorityCrlDistributionPoint'  = (Get-CloudPkiValueOrDefault -Value $link.Authority.certificateRevocationListUrl)
                    'CrlValidityDaysPublishedByIntune' = 7
                    'SoteriaLongLeafThresholdDays'   = $longLeafThresholdDays
                }
                State = ''
            }

            If ($null -ne $authorityRemainingDays -and $leafDays -gt $authorityRemainingDays) { $exceedsRemainingRows.Add($row) | Out-Null }
            ElseIf ($leafDays -gt $longLeafThresholdDays) { $longLeafRows.Add($row) | Out-Null }
            ElseIf ($leafDays -lt $shortLeafThresholdDays) { $shortLeafRows.Add($row) | Out-Null }
        }

        $key = ''
        If ($chainRows.Count -gt 0) { $key = 'IssuingExceedsRoot' }
        ElseIf ($exceedsRemainingRows.Count -gt 0) { $key = 'LeafExceedsAuthorityRemaining' }
        ElseIf ($longLeafRows.Count -gt 0) { $key = 'LongLeafValidity' }
        ElseIf ($shortLeafRows.Count -gt 0) { $key = 'ShortLeafValidity' }

        If ([string]::IsNullOrWhiteSpace($key)) { Return $null }

        ForEach ($row in $chainRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $exceedsRemainingRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $longLeafRows) { $finding.AffectedObjects.Add($row) | Out-Null }
        ForEach ($row in $shortLeafRows) { $finding.AffectedObjects.Add($row) | Out-Null }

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

Return Inspect-CloudPKIValidityPeriods
