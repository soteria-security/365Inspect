$script:CloudPkiLicenseErrorPattern = '(?i)(licen[cs]|subscription|not\s+entitled|SubscriptionRequired|PaymentRequired|Intune\s+Suite|add-?on)'
$script:CloudPkiAnyPurposeOid = '2.5.29.37.0'
$script:CloudPkiLowAffinityFields = @('PrincipalName', 'RFC822Name', 'IssuerAndSubject', 'Subject')
$script:CloudPkiHighAffinityFields = @('SubjectKeyIdentifier', 'SKI', 'SHA1PublicKey', 'IssuerAndSerialNumber')
$script:CloudPkiSpoofableSubjectVariables = @('IMEI', 'IMEINumber', 'Device_IMEI', 'SerialNumber', 'SERIALNUMBER', 'Device_Serial', 'FullyQualifiedDomainName', 'MEID', 'WiFiMacAddress', 'DeviceName')

function Get-CloudPkiGraphRoot {
    if ([string]::IsNullOrWhiteSpace("$(@($global:graphURI))")) { return 'graph.microsoft.com' }
    return "$(@($global:graphURI))"
}

function Get-CloudPkiHttpStatus {
    param($ErrorRecord)

    $exception = $ErrorRecord.Exception
    if ($null -ne $exception) {
        foreach ($propertyName in @('Response', 'StatusCode')) {
            $property = $exception.PSObject.Properties[$propertyName]
            if ($null -eq $property -or $null -eq $property.Value) { continue }
            $candidate = $property.Value
            if ($propertyName -eq 'Response') {
                $nested = $candidate.PSObject.Properties['StatusCode']
                if ($null -eq $nested) { continue }
                $candidate = $nested.Value
            }
            $parsed = $candidate -as [int]
            if ($null -ne $parsed) { return $parsed }
        }
    }
    if ("$ErrorRecord" -match '\b(4\d{2}|5\d{2})\b') { return [int]$Matches[1] }
    return 0
}

function Invoke-CloudPkiGraphGet {
    param(
        [Parameter(Mandatory = $true)][string] $Uri
    )

    $results = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    do {
        $response = Invoke-MgGraphRequest -Method GET -Uri $next
        if ($null -eq $response) { break }
        if ($response.value) { $results.AddRange([object[]]@($response.value)) }
        $next = $response.'@odata.nextLink'
    } while (-not [string]::IsNullOrWhiteSpace("$next"))

    return $results.ToArray()
}

function Get-CloudPkiAuthorities {
    $uri = "https://$(Get-CloudPkiGraphRoot)/beta/deviceManagement/cloudCertificationAuthority"

    try {
        $authorities = @(Invoke-CloudPkiGraphGet -Uri $uri)
    }
    catch {
        $status = Get-CloudPkiHttpStatus -ErrorRecord $_
        $detail = "$($_.Exception.Message)"
        if ($status -eq 402 -or ($status -in @(400, 403) -and $detail -match $script:CloudPkiLicenseErrorPattern)) {
            return [PSCustomObject]@{
                State       = 'Unlicensed'
                Authorities = @()
                Issuing     = @()
                Roots       = @()
                Detail      = $detail
                HttpStatus  = $status
            }
        }
        throw
    }

    if ($authorities.Count -eq 0) {
        return [PSCustomObject]@{
            State       = 'NotConfigured'
            Authorities = @()
            Issuing     = @()
            Roots       = @()
            Detail      = ''
            HttpStatus  = 200
        }
    }

    $issuing = @($authorities | Where-Object { "$($_.cloudCertificationAuthorityType)" -match '(?i)^issuing' })
    $roots = @($authorities | Where-Object { "$($_.cloudCertificationAuthorityType)" -match '(?i)^root' })

    return [PSCustomObject]@{
        State       = 'Present'
        Authorities = $authorities
        Issuing     = $issuing
        Roots       = $roots
        Detail      = ''
        HttpStatus  = 200
    }
}

function Get-CloudPkiAuthorityLabel {
    param($Authority)

    $name = "$($Authority.displayName)"
    if ([string]::IsNullOrWhiteSpace($name)) { $name = "$($Authority.commonName)" }
    if ([string]::IsNullOrWhiteSpace($name)) { $name = "$($Authority.id)" }
    return $name
}

function Get-CloudPkiValueOrDefault {
    param($Value, [string] $Default = 'Not Set')

    if ($null -eq $Value) { return $Default }
    if ($Value -is [string] -and [string]::IsNullOrWhiteSpace($Value)) { return $Default }
    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) {
        $items = @($Value)
        if ($items.Count -eq 0) { return $Default }
        return ($items -join ', ')
    }
    return "$Value"
}

function Get-CloudPkiLeafCertificates {
    param(
        [Parameter(Mandatory = $true)] $Authority
    )

    $uri = "https://$(Get-CloudPkiGraphRoot)/beta/deviceManagement/cloudCertificationAuthority/$($Authority.id)/cloudCertificationAuthorityLeafCertificate"
    return @(Invoke-CloudPkiGraphGet -Uri $uri)
}

function Get-CloudPkiScepProfiles {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()] $Authorities
    )

    $configurations = @(Invoke-CloudPkiGraphGet -Uri "https://$(Get-CloudPkiGraphRoot)/beta/deviceManagement/deviceConfigurations")
    $scepProfiles = @($configurations | Where-Object { "$($_.'@odata.type')" -match '(?i)scepcertificateprofile' })

    $matched = [System.Collections.Generic.List[object]]::new()
    foreach ($scepProfile in $scepProfiles) {
        $profileUrls = @($scepProfile.scepServerUrls | ForEach-Object { "$_" } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        foreach ($authority in @($Authorities)) {
            $authorityUrl = "$($authority.scepServerUrl)"
            if ([string]::IsNullOrWhiteSpace($authorityUrl) -and [string]::IsNullOrWhiteSpace("$($authority.id)")) { continue }

            $matchKind = ''
            foreach ($profileUrl in $profileUrls) {
                if (-not [string]::IsNullOrWhiteSpace($authorityUrl) -and $profileUrl.Trim() -eq $authorityUrl.Trim()) {
                    $matchKind = 'ScepServerUrl'
                    break
                }
                if (-not [string]::IsNullOrWhiteSpace("$($authority.id)") -and $profileUrl -like "*$($authority.id)*") {
                    $matchKind = 'AuthorityIdInUrl'
                    break
                }
            }
            if ([string]::IsNullOrWhiteSpace($matchKind)) { continue }

            $matched.Add([PSCustomObject]@{
                    Profile     = $scepProfile
                    Authority   = $authority
                    MatchKind   = $matchKind
                    ProfileUrls = $profileUrls
                }) | Out-Null
        }
    }

    return [PSCustomObject]@{
        AllScepProfiles = $scepProfiles
        CloudPkiLinked  = $matched.ToArray()
    }
}

function Get-CloudPkiCertificateThumbprint {
    param($CertificateValue)

    if ($null -eq $CertificateValue) { return '' }

    try {
        $bytes = $null
        if ($CertificateValue -is [byte[]]) { $bytes = $CertificateValue }
        elseif ($CertificateValue -is [string]) { $bytes = [System.Convert]::FromBase64String($CertificateValue) }
        else { $bytes = [System.Convert]::FromBase64String("$CertificateValue") }
        if ($null -eq $bytes -or $bytes.Length -eq 0) { return '' }

        $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$bytes)
        $thumbprint = "$($certificate.Thumbprint)"
        $certificate.Dispose()
        return $thumbprint
    }
    catch {
        Write-Verbose "Get-CloudPkiCertificateThumbprint: unreadable certificate blob ($($_.Exception.Message))."
        return ''
    }
}

function Get-CloudPkiEntraTrustStore {
    $entries = [System.Collections.Generic.List[object]]::new()
    $root = Get-CloudPkiGraphRoot

    $containers = @()
    try {
        $containers = @(Invoke-CloudPkiGraphGet -Uri "https://$root/beta/directory/publicKeyInfrastructure/certificateBasedAuthConfigurations")
    }
    catch {
        $status = Get-CloudPkiHttpStatus -ErrorRecord $_
        if ($status -notin @(400, 403, 404)) { throw }
        Write-Verbose "Get-CloudPkiEntraTrustStore: PKI-based trust store unavailable (HTTP $status)."
    }

    foreach ($container in $containers) {
        $authorities = @()
        try {
            $authorities = @(Invoke-CloudPkiGraphGet -Uri "https://$root/beta/directory/publicKeyInfrastructure/certificateBasedAuthConfigurations/$($container.id)/certificateAuthorities")
        }
        catch {
            Write-Verbose "Get-CloudPkiEntraTrustStore: could not read CAs in PKI container $($container.id)."
            continue
        }
        foreach ($authority in $authorities) {
            $thumbprint = "$($authority.thumbprint)"
            if ([string]::IsNullOrWhiteSpace($thumbprint)) { $thumbprint = Get-CloudPkiCertificateThumbprint -CertificateValue $authority.certificate }
            $entries.Add([PSCustomObject]@{
                    Store                  = 'PkiBased'
                    ContainerName          = "$($container.displayName)"
                    ContainerId            = "$($container.id)"
                    DisplayName            = "$($authority.displayName)"
                    Issuer                 = "$($authority.issuer)"
                    Thumbprint             = $thumbprint.ToUpperInvariant()
                    CertificateAuthorityType = "$($authority.certificateAuthorityType)"
                    CrlUrl                 = "$($authority.certificateRevocationListUrl)"
                    IsIssuerHintEnabled    = $authority.isIssuerHintEnabled
                    ExpirationDateTime     = $authority.expirationDateTime
                }) | Out-Null
        }
    }

    $organizations = @()
    try {
        $organizations = @(Invoke-CloudPkiGraphGet -Uri "https://$root/beta/organization")
    }
    catch {
        Write-Verbose "Get-CloudPkiEntraTrustStore: organization collection unavailable."
    }

    foreach ($organization in $organizations) {
        $classic = $null
        try {
            $classic = Invoke-MgGraphRequest -Method GET -Uri "https://$root/beta/organization/$($organization.id)/certificateBasedAuthConfiguration"
        }
        catch {
            Write-Verbose "Get-CloudPkiEntraTrustStore: classic trust store unavailable for organization $($organization.id)."
            continue
        }
        foreach ($configuration in @($classic.value)) {
            foreach ($authority in @($configuration.certificateAuthorities)) {
                $thumbprint = Get-CloudPkiCertificateThumbprint -CertificateValue $authority.certificate
                $entries.Add([PSCustomObject]@{
                        Store                  = 'Classic'
                        ContainerName          = 'Classic trust store'
                        ContainerId             = "$($configuration.id)"
                        DisplayName            = "$($authority.issuer)"
                        Issuer                 = "$($authority.issuer)"
                        Thumbprint             = $thumbprint.ToUpperInvariant()
                        CertificateAuthorityType = $(if ($authority.isRootAuthority -eq $true) { 'root' } else { 'intermediate' })
                        CrlUrl                 = "$($authority.certificateRevocationListUrl)"
                        IsIssuerHintEnabled    = $null
                        ExpirationDateTime     = $null
                    }) | Out-Null
            }
        }
    }

    return $entries.ToArray()
}

function Get-CloudPkiCbaConfiguration {
    $root = Get-CloudPkiGraphRoot
    $configuration = $null
    try {
        $configuration = Invoke-MgGraphRequest -Method GET -Uri "https://$root/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/X509Certificate"
    }
    catch {
        $status = Get-CloudPkiHttpStatus -ErrorRecord $_
        if ($status -notin @(400, 403, 404)) { throw }
        Write-Verbose "Get-CloudPkiCbaConfiguration: X509Certificate method configuration unavailable (HTTP $status)."
        return $null
    }
    return $configuration
}

function Resolve-CloudPkiCbaTrust {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()] $Authorities,
        [AllowEmptyCollection()] $TrustStore,
        $CbaConfiguration
    )

    $trustEntries = @($TrustStore)
    $state = "$($CbaConfiguration.state)"
    $modeConfiguration = $CbaConfiguration.authenticationModeConfiguration
    $defaultMode = "$($modeConfiguration.x509CertificateAuthenticationDefaultMode)"
    if ([string]::IsNullOrWhiteSpace($defaultMode)) { $defaultMode = 'x509CertificateSingleFactor' }
    $defaultAffinity = "$($modeConfiguration.x509CertificateDefaultRequiredAffinityLevel)"
    if ([string]::IsNullOrWhiteSpace($defaultAffinity)) { $defaultAffinity = 'low' }

    $bindings = @($CbaConfiguration.certificateUserBindings) | Sort-Object { [int]"$($_.priority)" }
    $lowAffinityBindings = @($bindings | Where-Object {
            $field = "$($_.x509CertificateField)"
            $declared = "$($_.trustAffinityLevel)"
            if ($declared -eq 'high') { return $false }
            if ($declared -eq 'low') { return $true }
            return ($script:CloudPkiLowAffinityFields -contains $field)
        })

    $trusted = [System.Collections.Generic.List[object]]::new()
    foreach ($authority in @($Authorities)) {
        $thumbprint = "$($authority.thumbprint)".ToUpperInvariant()
        if ([string]::IsNullOrWhiteSpace($thumbprint)) { continue }
        $match = @($trustEntries | Where-Object { $_.Thumbprint -eq $thumbprint })
        if ($match.Count -eq 0) { continue }
        $trusted.Add([PSCustomObject]@{
                Authority  = $authority
                TrustEntry = $match[0]
            }) | Out-Null
    }

    return [PSCustomObject]@{
        CbaState            = $(if ([string]::IsNullOrWhiteSpace($state)) { 'Not Set' } else { $state })
        CbaEnabled          = ($state -eq 'enabled')
        DefaultMode         = $defaultMode
        DefaultAffinity     = $defaultAffinity
        Bindings            = $bindings
        LowAffinityBindings = $lowAffinityBindings
        TrustStoreEntries   = $trustEntries
        TrustedAuthorities  = $trusted.ToArray()
        HasTrustedAuthority = ($trusted.Count -gt 0)
    }
}

function Get-CloudPkiScepProfileFacts {
    param(
        [Parameter(Mandatory = $true)] $Link
    )

    $scepProfile = $Link.Profile
    $subjectFormat = "$($scepProfile.subjectNameFormatString)"
    if ([string]::IsNullOrWhiteSpace($subjectFormat)) { $subjectFormat = "$($scepProfile.subjectNameFormat)" }
    $sanFormat = "$($scepProfile.subjectAlternativeNameFormatString)"
    $sanType = "$($scepProfile.subjectAlternativeNameType)"

    $combined = "$subjectFormat $sanFormat"
    $spoofable = @($script:CloudPkiSpoofableSubjectVariables | Where-Object { $combined -match "(?i)\{\{\s*$([regex]::Escape($_))\s*\}\}" })

    $identityBearing = $false
    if ($sanType -match '(?i)userPrincipalName|emailAddress') { $identityBearing = $true }
    if ($combined -match '(?i)\{\{\s*(UserPrincipalName|EmailAddress|UserName|OnPremisesSamAccountName|OnPrem_Distinguished_Name)\s*\}\}') { $identityBearing = $true }
    foreach ($custom in @($scepProfile.customSubjectAlternativeNames)) {
        if ("$($custom.sanType)" -match '(?i)userPrincipalName|emailAddress|customAzureADAttribute') { $identityBearing = $true }
    }

    $store = "$($scepProfile.certificateStore)"
    $keyStorageProvider = "$($scepProfile.keyStorageProvider)"
    $ekus = @($scepProfile.extendedKeyUsages | ForEach-Object { "$($_.objectIdentifier)" } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    return [PSCustomObject]@{
        Id                   = "$($scepProfile.id)"
        DisplayName          = "$($scepProfile.displayName)"
        OdataType            = "$($scepProfile.'@odata.type')"
        AuthorityName        = (Get-CloudPkiAuthorityLabel -Authority $Link.Authority)
        AuthorityId          = "$($Link.Authority.id)"
        MatchKind            = "$($Link.MatchKind)"
        SubjectNameFormat    = $subjectFormat
        SubjectAlternativeNameFormat = $sanFormat
        SubjectAlternativeNameType   = $sanType
        CustomSubjectAlternativeNames = @($scepProfile.customSubjectAlternativeNames)
        SpoofableVariables   = $spoofable
        IsIdentityBearing    = $identityBearing
        CertificateStore     = $store
        IsDeviceStore        = ($store -match '(?i)machine')
        KeyStorageProvider   = $keyStorageProvider
        UsesSoftwareKsp      = ($keyStorageProvider -match '(?i)useSoftwareKsp|OtherwiseUseSoftwareKsp')
        KeySize              = "$($scepProfile.keySize)"
        HashAlgorithm        = "$($scepProfile.hashAlgorithm)"
        ExtendedKeyUsageOids = $ekus
        ValidityValue        = $scepProfile.certificateValidityPeriodValue
        ValidityScale        = "$($scepProfile.certificateValidityPeriodScale)"
        RenewalThreshold     = $scepProfile.renewalThresholdPercentage
        RoleScopeTagIds      = @($scepProfile.roleScopeTagIds)
    }
}

function ConvertTo-CloudPkiValidityDays {
    param($Value, [string] $Scale)

    if ($null -eq $Value) { return $null }
    $numeric = 0
    if (-not [int]::TryParse("$Value", [ref]$numeric)) { return $null }
    if ($numeric -le 0) { return $null }

    switch -Regex ("$Scale") {
        '(?i)^days$' { return $numeric }
        '(?i)^months$' { return [int][Math]::Round($numeric * 30.4375) }
        '(?i)^years$' { return [int][Math]::Round($numeric * 365.25) }
        default { return $null }
    }
}
