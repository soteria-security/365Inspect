$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$cloudPkiHelper = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'CloudPKI-Helpers.ps1')

. $cloudPkiHelper

Function Inspect-CloudPKIEntraCBATrust {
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

        If (-not $trust.HasTrustedAuthority) { Return $null }

        $rules = @($cbaConfiguration.authenticationModeConfiguration.rules)
        $policyOidRuleCount = @($rules | Where-Object { "$($_.x509CertificateRuleType)" -match '(?i)policyOID' }).Count

        $rows = [System.Collections.Generic.List[object]]::new()
        $sawMultiFactorLowAffinity = $false
        $sawLowAffinity = $false
        $sawSingleFactorHighAffinity = $false

        ForEach ($entry in $trust.TrustedAuthorities) {
            $authority = $entry.Authority
            $subjectKey = ("$($authority.subjectName)" -replace '\s', '').ToLowerInvariant()

            $effectiveMode = $trust.DefaultMode
            $effectiveAffinity = $trust.DefaultAffinity
            $matchedRule = 'None'

            ForEach ($rule in $rules) {
                $ruleType = "$($rule.x509CertificateRuleType)"
                If ($ruleType -notmatch '(?i)issuerSubject') { Continue }
                $identifier = "$($rule.issuerSubjectIdentifier)"
                If ([string]::IsNullOrWhiteSpace($identifier)) { $identifier = "$($rule.identifier)" }
                If ([string]::IsNullOrWhiteSpace($identifier)) { Continue }
                If (($identifier -replace '\s', '').ToLowerInvariant() -ne $subjectKey) { Continue }

                If (-not [string]::IsNullOrWhiteSpace("$($rule.x509CertificateAuthenticationMode)")) { $effectiveMode = "$($rule.x509CertificateAuthenticationMode)" }
                If (-not [string]::IsNullOrWhiteSpace("$($rule.x509CertificateRequiredAffinityLevel)")) { $effectiveAffinity = "$($rule.x509CertificateRequiredAffinityLevel)" }
                $matchedRule = "$ruleType : $identifier"
            }

            $lowAffinityInEffect = (($effectiveAffinity -ne 'high') -and (@($trust.LowAffinityBindings).Count -gt 0))
            $isMultiFactor = ($effectiveMode -match '(?i)MultiFactor')

            $bindingSummary = @($trust.Bindings | ForEach-Object { "$($_.priority): $($_.x509CertificateField) -> $($_.userProperty)" })
            $lowAffinitySummary = @($trust.LowAffinityBindings | ForEach-Object { "$($_.priority): $($_.x509CertificateField) -> $($_.userProperty)" })

            $rows.Add([PSCustomObject]@{
                    Name  = (Get-CloudPkiAuthorityLabel -Authority $authority)
                    Prop  = [PSCustomObject]@{
                        'CertificationAuthorityId'    = (Get-CloudPkiValueOrDefault -Value $authority.id)
                        'CertificationAuthorityType'  = (Get-CloudPkiValueOrDefault -Value $authority.cloudCertificationAuthorityType)
                        'SubjectName'                 = (Get-CloudPkiValueOrDefault -Value $authority.subjectName)
                        'Thumbprint'                  = (Get-CloudPkiValueOrDefault -Value $authority.thumbprint)
                        'KeyPlatform'                 = (Get-CloudPkiValueOrDefault -Value $authority.keyPlatform)
                        'TrustStore'                  = (Get-CloudPkiValueOrDefault -Value $entry.TrustEntry.Store)
                        'TrustStoreContainer'         = (Get-CloudPkiValueOrDefault -Value $entry.TrustEntry.ContainerName)
                        'TrustStoreCrlUrl'            = (Get-CloudPkiValueOrDefault -Value $entry.TrustEntry.CrlUrl)
                        'CbaState'                    = (Get-CloudPkiValueOrDefault -Value $trust.CbaState)
                        'TenantDefaultMode'           = (Get-CloudPkiValueOrDefault -Value $trust.DefaultMode)
                        'TenantDefaultAffinity'       = (Get-CloudPkiValueOrDefault -Value $trust.DefaultAffinity)
                        'MatchedIssuerRule'           = $matchedRule
                        'EffectiveAuthenticationMode' = (Get-CloudPkiValueOrDefault -Value $effectiveMode)
                        'EffectiveRequiredAffinity'   = (Get-CloudPkiValueOrDefault -Value $effectiveAffinity)
                        'ConfiguredUserBindings'      = (Get-CloudPkiValueOrDefault -Value $bindingSummary -Default 'None configured')
                        'LowAffinityBindings'         = (Get-CloudPkiValueOrDefault -Value $lowAffinitySummary -Default 'None')
                        'PolicyOidRulesNotEvaluated'  = $policyOidRuleCount
                    }
                    State = ''
                }) | Out-Null

            If (-not $trust.CbaEnabled) { Continue }
            If ($isMultiFactor -and $lowAffinityInEffect) { $sawMultiFactorLowAffinity = $true }
            ElseIf ($lowAffinityInEffect) { $sawLowAffinity = $true }
            ElseIf (-not $isMultiFactor) { $sawSingleFactorHighAffinity = $true }
        }

        $key = ''
        If (-not $trust.CbaEnabled) { $key = 'TrustedCbaDisabled' }
        ElseIf ($sawMultiFactorLowAffinity) { $key = 'MultiFactorLowAffinity' }
        ElseIf ($sawLowAffinity) { $key = 'LowAffinityBinding' }
        ElseIf ($sawSingleFactorHighAffinity) { $key = 'SingleFactorHighAffinity' }

        If ([string]::IsNullOrWhiteSpace($key)) { Return $null }

        ForEach ($row in $rows) { $finding.AffectedObjects.Add($row) | Out-Null }

        If ($key -in @('TrustedCbaDisabled')) { Return $null }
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

Return Inspect-CloudPKIEntraCBATrust
