$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-Fido2PasskeyAttestation {
    Try {
        # License gate: Authentication Methods Policy / FIDO2 require Entra ID P1+.
        $skus = (Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/subscribedSkus").Value
        $hasPremium = $false
        foreach ($sku in $skus) {
            foreach ($plan in $sku.servicePlans) {
                if (($plan.servicePlanName -eq 'AAD_PREMIUM' -or $plan.servicePlanName -eq 'AAD_PREMIUM_P2') -and $plan.provisioningStatus -eq 'Success') {
                    $hasPremium = $true; break
                }
            }
            if ($hasPremium) { break }
        }
        if (-not $hasPremium) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - FIDO2 / Passkey Authentication Method Lacks Attestation Enforcement or Profile Restrictions'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P1'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P1 or higher to enable this capability.'
                    }
                    State = ''
                })
            Return $finding
        }

        # Read the FIDO2 method configuration.
        $config = $null
        Try {
            $config = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/Fido2"
        }
        Catch {
            If ($_.Exception.Message -match "(404|NotFound|400|BadRequest|ResourceNotFound)") {
                Return $null
            }
            Throw
        }
        if ($null -eq $config) { Return $null }

        # Skip if FIDO2 is disabled tenant-wide; user can't have weak attestation if nobody can register a passkey.
        if ($config.state -ne 'enabled') { Return $null }

        $issues = [System.Collections.Generic.List[String]]::new()

        $attestation = $config.attestationEnforcement
        if ([string]::IsNullOrEmpty($attestation) -or $attestation -ne 'enforced') {
            $issues.Add("attestationEnforcement is '$(if ([string]::IsNullOrEmpty($attestation)) { 'Not Set' } else { $attestation })' (recommended: enforced)")
        }

        $defaultProfile = $config.defaultPasskeyProfile
        if ($null -eq $defaultProfile -or [string]::IsNullOrEmpty($defaultProfile.id)) {
            $issues.Add('defaultPasskeyProfile is not configured (recommended: AAGUID allow-list profile)')
        }

        $passkeyTypes = @($config.passkeyTypes)
        if ($passkeyTypes.Count -eq 0) {
            $issues.Add('passkeyTypes is unset (recommended: restrict to deviceBound where organizational policy requires hardware-backed keys)')
        }
        elseif ($passkeyTypes -contains 'synced' -and $passkeyTypes -notcontains 'deviceBound') {
            # Allowing only synced is unusual for an enterprise — flag it for review.
            $issues.Add("passkeyTypes is restricted to '$($passkeyTypes -join ', ')' (review: synced-only excludes device-bound hardware keys)")
        }

        # AAGUID restriction check via existing keyRestrictions block.
        $keyRestrictions = $config.keyRestrictions
        $aaguidEnforced = $false
        if ($null -ne $keyRestrictions -and $keyRestrictions.isEnforced -eq $true -and @($keyRestrictions.aaGuids).Count -gt 0) {
            $aaguidEnforced = $true
        }
        if (-not $aaguidEnforced) {
            $issues.Add('keyRestrictions.isEnforced is false or the AAGUID list is empty (recommended: AAGUID allow-list of approved vendors)')
        }

        if ($issues.Count -eq 0) { Return $null }

        $row = [PSCustomObject]@{
            Name  = 'FIDO2 Authentication Method Configuration'
            Prop  = [PSCustomObject]@{
                'State'                  = if ([string]::IsNullOrEmpty($config.state)) { 'Not Set' } else { $config.state }
                'AttestationEnforcement' = if ([string]::IsNullOrEmpty($attestation)) { 'Not Set' } else { $attestation }
                'DefaultPasskeyProfile'  = if ($null -ne $defaultProfile.displayName) { "$($defaultProfile.displayName) ($($defaultProfile.id))" } elseif ($null -ne $defaultProfile.id) { $defaultProfile.id } else { 'Not Set' }
                'PasskeyTypes'           = if ($passkeyTypes.Count -gt 0) { ($passkeyTypes -join ', ') } else { 'Not Set' }
                'AAGUIDAllowListEnforced' = if ($aaguidEnforced) { 'True' } else { 'False' }
                'AAGUIDCount'            = if ($null -ne $keyRestrictions) { @($keyRestrictions.aaGuids).Count } else { 0 }
                'Findings'               = ($issues -join '; ')
            }
            State = ''
        }

        $finding.AffectedObjects = @($row)

        # AttestationGap when attestation enforcement itself is missing; otherwise the gaps are
        # profile or type restrictions only.
        $discriminator = if ([string]::IsNullOrEmpty($attestation) -or $attestation -ne 'enforced') { 'AttestationGap' } else { 'ProfileRestrictionGap' }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

Return Inspect-Fido2PasskeyAttestation
