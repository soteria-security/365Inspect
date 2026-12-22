# Canonical requirement -> regex patterns satisfied by a tenant catalog entry (service plan
# token, SKU part number, or friendly name; matching is case-insensitive).
$script:LicenseRequirementRules = [ordered]@{
    'Microsoft Entra ID P1'                      = @('^AAD_PREMIUM$', '^AAD_PREMIUM_P2$')
    'Microsoft Entra ID P2'                      = @('^AAD_PREMIUM_P2$')
    'Microsoft Defender for Office 365 Plan 1'   = @('^ATP_ENTERPRISE', '^THREAT_INTELLIGENCE')
    'Microsoft Defender for Office 365 Plan 2'   = @('^THREAT_INTELLIGENCE')
    # No trailing anchor: ADALLOM_S_STANDALONE_DOD is the only Cloud Apps plan in Microsoft 365 F5
    # Compliance Add-on AR (DOD). ADALLOM_S_DISCOVERY and ADALLOM_S_O365 stay excluded on purpose;
    # they are Cloud App Discovery and Office 365 Cloud App Security, not the full product.
    'Microsoft Defender for Cloud Apps'          = @('^ADALLOM_S_STANDALONE')
    # INTUNE_A is the floor. INTUNE_EDU and INTUNE_SMBIZ are deliberately absent: no product in the
    # reference carries either without also carrying INTUNE_A, so matching them adds nothing.
    'Microsoft Intune Plan 1'                    = @('^INTUNE_A')
    'Windows 365'                                = @('^CPC_')
    'Azure Rights Management'                    = @('^RMS_S_PREMIUM', '^RMS_S_ENTERPRISE')
    # No trailing anchor: RMS_S_PREMIUM2_GOV ships in Microsoft 365 GCC G5 and M365 G5 GOV, and
    # for this rule those products carry no other satisfying token. Unused by the corpus today,
    # corrected 2026-10-20 so it is not wrong the first time an inspector declares it.
    'Azure Information Protection Plan 2'        = @('^RMS_S_PREMIUM2')
    'Office 365 Privileged Access Management'    = @('^PAM_ENTERPRISE')
    'Power BI Pro'                               = @('^BI_AZURE_P2$')
    'Microsoft 365 Copilot'                      = @('^M365_COPILOT')
    'Microsoft Purview eDiscovery (Premium)'     = @('^EQUIVIO_ANALYTICS')
    # Anchored on purpose. COMMUNICATIONS_DLP and COMMUNICATION_COMPLIANCE_FOR_AGENTS are adjacent
    # capabilities rather than the product: the first is DLP for communications, the second ships
    # only in Agent 365 and covers agents. Verified 2026-10-20.
    'Microsoft Purview Communication Compliance' = @('^MICROSOFT_COMMUNICATION_COMPLIANCE$', '^COMMUNICATIONS_COMPLIANCE$')
    'Microsoft Purview Insider Risk Management'  = @('^INSIDER_RISK')
    'Microsoft Purview Endpoint DLP'             = @('^MICROSOFTENDPOINTDLP$')
    'Microsoft Purview Data Loss Prevention'     = @('^EXCHANGE_S_ENTERPRISE$', '^MIP_S_CLP[12]$', '^BPOS_S_DLPADDON$')
    'Microsoft Purview Information Barriers'     = @('^INFORMATION_BARRIERS$')
    'Microsoft Purview Customer Key'             = @('^CUSTOMER_KEY$')
    'Customer Lockbox'                           = @('^LOCKBOX_ENTERPRISE', '^CustomerLockbox')
    'Microsoft Defender for Identity'            = @('^ATA$')
    # Deliberately loose between the Entra prefix and GOVERNANCE. Microsoft documents government
    # Entra ID Governance products for GCC, GCC-High and DoD but publishes no service plan token
    # for them, and 73% of the government-specific tokens in the reference are a commercial token
    # plus a government suffix. Verified 2026-10-20: this pattern matches the same four real
    # identifiers as the anchored form (zero false positives) while also covering a suffixed or
    # infixed government variant. It does not match Purview INFO_GOVERNANCE or the Defender app
    # governance tokens, which were the collision risks.
    'Microsoft Entra ID Governance'              = @('^ENTRA.*GOVERNANCE', '^MICROSOFT_ENTRA.*GOVERNANCE', '^MICROSOFT_ENTRA_SUITE', '^MICROSOFT_365_E7$')
    # Privileged Identity Management is satisfied by Entra ID P2 OR Microsoft Entra ID Governance:
    # "You need either Microsoft Entra ID Governance licenses or Microsoft Entra ID P2 licenses to
    # use PIM and all of its settings", and the ID Governance product requires only a prerequisite
    # containing AAD_PREMIUM or AAD_PREMIUM_P2, so a P1 + ID Governance tenant has PIM without ever
    # holding AAD_PREMIUM_P2. Verified 2026-10-18 against
    # https://learn.microsoft.com/en-us/entra/id-governance/licensing-fundamentals
    # Kept separate from 'Microsoft Entra ID P2' on purpose: Identity Protection is NOT included in
    # ID Governance, so widening the plain P2 rule would wrongly un-gate the risk inspectors.
    'Microsoft Entra ID P2 or Microsoft Entra ID Governance' = @('^AAD_PREMIUM_P2$', '^ENTRA.*GOVERNANCE', '^MICROSOFT_ENTRA.*GOVERNANCE', '^MICROSOFT_ENTRA_SUITE', '^MICROSOFT_365_E7$')
    # The Agent and App Package Management API "requires a Microsoft Agent 365 license" and names no
    # Microsoft 365 Copilot alternative, so Copilot alone does not satisfy it (live 403 on a tenant
    # without Agent 365, 2026-11-20). AGENT_365 ships in Agent 365 and Microsoft 365 E7; verified
    # 2026-11-21 in the service plan reference. Anchored: AUDIT_FOR_AGENTS and the other *_FOR_AGENTS
    # plans are adjacent capabilities, not the product.
    # https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/api/admin-settings/package/overview
    'Microsoft Agent 365'                        = @('^AGENT_365$', '^MICROSOFT_365_E7$')
    'Exchange Online Archiving'                  = @('^EXCHANGE_S_ARCHIVE', '^EXCHANGE_S_ENTERPRISE')
    'Microsoft Purview Audit (Premium)'          = @('^M365_ADVANCED_AUDITING$')
    'Teams Premium'                              = @('^TEAMSPRO', '^MICROSOFT_TEAMS_PREMIUM', 'TEAMS_PREMIUM')
    # Compound requirement: the call-recording control is remediable with either Teams Phone
    # (MCOEV, for call queues) or Teams Premium (TEAMSPRO, for automatic recording). Gate only when
    # the tenant holds neither.
    'Teams Phone (call queues); Teams Premium (automatic recording)' = @('^MCOEV', '^TEAMSPRO', 'TEAMS_PREMIUM', 'MICROSOFT 365 PHONE SYSTEM')
}

function Resolve-LicenseRequirementName([string]$Requirement) {
    # Normalizes a LicenseRequirement value to a canonical rule key, or $null when the value
    # never gates (blank, Not Applicable, free-tier, base-service, or unrecognized text).
    $r = "$Requirement".Trim()
    if (-not $r -or $r -eq 'Not Applicable' -or $r -eq 'None') { return $null }
    if ($script:LicenseRequirementRules.Contains($r)) { return $r }
    if ($r -match '(?i)\bfree\b') { return $null }
    if ($r -match '(?i)entra id p2|azure active directory premium 2') { return 'Microsoft Entra ID P2' }
    if ($r -match '(?i)entra id p1|azure active directory premium 1|premium 1 or higher') { return 'Microsoft Entra ID P1' }
    # Intune Plan 1 is the licensing floor for device management; "Plan 1 or higher" / "Plan 2"
    # all satisfy it, and higher tiers still carry the INTUNE_A base plan.
    if ($r -match '(?i)azure information protection plan 1') { return 'Azure Rights Management' }
    if ($r -match '(?i)\bintune\b') { return 'Microsoft Intune Plan 1' }
    # SharePoint Advanced Management is delivered via a Microsoft 365 Copilot license, the SAM Plan 1
    # standalone add-on, or Microsoft 365 E7. Microsoft's service-plan reference publishes no distinct
    # subscribedSkus token for the standalone add-on, so SAM cannot be gated without risking false
    # suppression of a real finding on an add-on-licensed tenant. Fail open (never gate).
    if ($r -match '(?i)sharepoint advanced management') { return $null }
    if ($r -match '(?i)sharepoint|onedrive') { return $null }
    Write-Verbose "Unrecognized LicenseRequirement '$r'; treating as not license gated."
    return $null
}

function Get-TenantLicenseCatalog {
    [CmdletBinding()]
    param ()
    try {
        $skus = @((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value)

        # Every subscribedSku carries accountId, which is the tenant id the SKU belongs to. If none
        # of them belongs to the tenant this Graph session is connected to, the payload is not this
        # tenant's and must not gate anything. Discarding it disables gating for the run, so this
        # cannot suppress a finding, and the warning names both ids so the run output shows what
        # happened. Added after a run gated 103 findings on another tenant's catalog. Get-MgContext
        # is absent in an offline test process, so a failure to read it skips the guard.
        $contextTenant = ''
        try { $contextTenant = "$((Get-MgContext -ErrorAction Stop).TenantId)".Trim() } catch { $contextTenant = '' }
        $accountIds = @($skus | ForEach-Object { "$($_.accountId)".Trim() } | Where-Object { $_ } | Sort-Object -Unique)
        if ($contextTenant -and $accountIds.Count -and ($accountIds -notcontains $contextTenant)) {
            Write-Warning "Tenant licence catalog rejected: the subscribedSkus payload belongs to tenant $($accountIds -join ', ') but this session is connected to tenant $contextTenant. License gating disabled for this run."
            $global:SoteriaLicenseCatalogRaw = @()
            return @()
        }
        $global:SoteriaLicenseCatalogRaw = @($skus)
        $catalog = [System.Collections.Generic.List[string]]::new()
        foreach ($sku in @($skus)) {
            if ("$($sku.capabilityStatus)" -in @('Deleted', 'LockedOut', 'Suspended')) { continue }
            if ($null -ne $sku.prepaidUnits) {
                $usable = 0
                foreach ($f in 'enabled', 'warning') {
                    $n = 0
                    if ([int]::TryParse("$($sku.prepaidUnits.$f)", [ref]$n)) { $usable += $n }
                }
                if ($usable -le 0) { continue }
            }
            if ($sku.skuPartNumber) { $catalog.Add([string]$sku.skuPartNumber) | Out-Null }
            foreach ($plan in @($sku.servicePlans)) {
                # Only plans in a usable state count as owned capability.
                if ("$($plan.provisioningStatus)" -in @('Success', 'PendingInput', 'PendingActivation', '')) {
                    $catalog.Add([string]$plan.servicePlanName) | Out-Null
                }
            }
        }
        return @($catalog | Where-Object { $_ } | Sort-Object -Unique)
    }
    catch {
        Write-Warning "Failed to read tenant license catalog: $($_.Exception.Message). License gating disabled for this run."
        return @()
    }
}

function Get-LicenseCatalogStamp {
    [CmdletBinding()]
    param ()
    return "$($global:tenantDomain)|$($global:SoteriaRunId)|license-catalog-v1"
}

function Get-TenantLicenseCatalogCached {
    [CmdletBinding()]
    param ()
    $stamp = Get-LicenseCatalogStamp
    $memo = $global:SoteriaLicenseCatalog
    if ($null -eq $memo -or "$($memo.Stamp)" -ne $stamp) {
        $memo = [PSCustomObject]@{ Stamp = $stamp; Catalog = @(Get-TenantLicenseCatalog) }
        $global:SoteriaLicenseCatalog = $memo
    }
    return @($memo.Catalog)
}

function Get-LicenseGateDetail {
    [CmdletBinding()]
    param ([string] $Requirement)

    $name = Resolve-LicenseRequirementName $Requirement
    if ($null -eq $name) { return '' }

    $raw = @($global:SoteriaLicenseCatalogRaw)
    if (-not $raw.Count) { return 'the tenant licence catalogue could not be read' }

    foreach ($pattern in $script:LicenseRequirementRules[$name]) {
        foreach ($sku in $raw) {
            $tokens = @("$($sku.skuPartNumber)")
            foreach ($plan in @($sku.servicePlans)) { $tokens += "$($plan.servicePlanName)" }
            if (-not @($tokens | Where-Object { $_ -match "(?i)$pattern" }).Count) { continue }

            $part = "$($sku.skuPartNumber)"
            switch ("$($sku.capabilityStatus)") {
                'Suspended' { return "$part is present but suspended: the subscription was cancelled and its units cannot be assigned" }
                'LockedOut' { return "$part is present but locked out: the subscription was cancelled" }
                'Deleted' { return "$part is present but deleted" }
                default { return "$part is present but has no enabled or grace-period seats" }
            }
        }
    }
    return 'no subscription in the tenant carries a plan that satisfies it'
}

function Test-LicenseRequirement {
    # $true when the tenant meets the requirement (or the requirement never gates, or no catalog
    # is available); $false only when the requirement is recognized and confidently unmet.
    [CmdletBinding()]
    param (
        [string] $Requirement,
        [AllowEmptyCollection()][string[]] $Catalog = @()
    )
    # A requirement naming two products joined by " and " is a conjunction: every component must
    # be met. The table itself is OR-only, so this is resolved here rather than by inventing a
    # combined key. An unrecognised component still fails open, which reduces the conjunction to
    # the components that are recognised. Checked against the table first so a literal key that
    # happens to contain the word is never split.
    $req = "$Requirement".Trim()
    if (-not $script:LicenseRequirementRules.Contains($req) -and $req -match '(?i) and ') {
        foreach ($part in @($req -split '(?i) and ')) {
            if (-not (Test-LicenseRequirement -Requirement $part -Catalog $Catalog)) { return $false }
        }
        return $true
    }

    $name = Resolve-LicenseRequirementName $Requirement
    if ($null -eq $name) { return $true }
    if (-not @($Catalog).Count) { return $true }
    foreach ($pattern in $script:LicenseRequirementRules[$name]) {
        foreach ($entry in $Catalog) {
            if ($entry -match "(?i)$pattern") { return $true }
        }
    }
    return $false
}

function Get-TenantSubscribedSkusCached {
    [CmdletBinding()]
    param ()
    [void](Get-TenantLicenseCatalogCached)
    return @($global:SoteriaLicenseCatalogRaw)
}

function Add-LicenseGateEvidence {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)] $Finding,
        [string] $Requirement,
        [ValidateSet('License', 'Cloud')] [string] $Reason = 'License'
    )
    $req = "$Requirement".Trim()
    if (-not $req -or $req -in @('Not Applicable', 'None')) { $req = "$($Finding.LicenseRequirement)".Trim() }
    if (-not $req -or $req -in @('Not Applicable', 'None')) { $req = 'Not determined' }
    $status = if ($Reason -eq 'Cloud') { 'Not available in this cloud' } else { 'Not licensed' }
    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($o in @($Finding.AffectedObjects)) {
        if ($null -eq $o) { continue }
        if ($o -is [string]) { $o = [PSCustomObject]@{ Name = 'Detail'; Prop = [PSCustomObject]@{ 'Detail' = $o }; State = '' } }
        if ($o.PSObject.Properties.Name -contains 'Prop' -and $o.Prop -and "$($o.Prop.Status)" -eq 'Unlicensed') { $o.Prop.Status = 'Not licensed' }
        $rows.Add($o)
    }
    if (-not @($rows | Where-Object { $_.PSObject.Properties.Name -contains 'Prop' -and "$($_.Prop.Status)" -match '(?i)not licensed|not available|not published' }).Count) {
        $rows.Insert(0, [PSCustomObject]@{ Name = "Licensing - $($Finding.FindingName)"; Prop = [PSCustomObject]@{ 'Status' = $status; 'RequiredLicense' = $req }; State = '' })
    }
    foreach ($o in $rows) { Add-Member -InputObject $o -NotePropertyName 'LicenseGate' -NotePropertyValue $req -Force }
    $Finding.AffectedObjects = $rows
}

function Test-LicenseGateEvidence {
    param ($AffectedObjects)
    $rows = @($AffectedObjects | Where-Object { $null -ne $_ })
    $rows.Count -gt 0 -and -not @($rows | Where-Object { $_.PSObject.Properties.Name -notcontains 'LicenseGate' }).Count
}
