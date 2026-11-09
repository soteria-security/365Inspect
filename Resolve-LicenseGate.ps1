# SOTERIA-VERIFIED: Core PowerShell plus one Invoke-GraphRequest REST call (same
# beta/subscribedSkus endpoint Inspect-TenantLicenseLevel already uses). No Invoke-Expression or
# runtime evaluation of JSON-sourced strings.
#
# License-gating helper. Findings for capabilities the tenant is not licensed to configure are
# marked license gated: displayed at Informational severity, never deducted from the assessment
# score, and labeled with the missing LicenseRequirement. Missing licensing is a procurement
# decision, not a misconfiguration.
#
# An inspector's JSON LicenseRequirement names the license needed to REMEDIATE the finding, using
# the canonical vocabulary below. 'Not Applicable', 'None', blank, and unrecognized values never
# gate (fail open: a missing requirement keeps today's behavior; a wrong one would falsely
# suppress findings). Satisfying-plan token lists were verified against Microsoft's "Product
# names and service plan identifiers for licensing" CSV (July 2026); each list includes the
# supersets that imply the capability (for example Entra ID P2 satisfies a P1 requirement).
#
# Dot-sourced like Write-ErrorLog.ps1:
#   . "$PSScriptRoot\Resolve-LicenseGate.ps1"

# Canonical requirement -> regex patterns satisfied by a tenant catalog entry (service plan
# token, SKU part number, or friendly name; matching is case-insensitive).
$script:LicenseRequirementRules = [ordered]@{
    'Microsoft Entra ID P1'                      = @('^AAD_PREMIUM$', '^AAD_PREMIUM_P2$', 'ENTRA ID P[12]', 'AZURE ACTIVE DIRECTORY PREMIUM')
    'Microsoft Entra ID P2'                      = @('^AAD_PREMIUM_P2$', 'ENTRA ID P2', 'AZURE ACTIVE DIRECTORY PREMIUM P2')
    'Microsoft Defender for Office 365 Plan 1'   = @('^ATP_ENTERPRISE', '^THREAT_INTELLIGENCE$', 'DEFENDER FOR OFFICE 365 \(PLAN [12]\)')
    'Microsoft Defender for Office 365 Plan 2'   = @('^THREAT_INTELLIGENCE$', 'DEFENDER FOR OFFICE 365 \(PLAN 2\)')
    'Microsoft Defender for Cloud Apps'          = @('^ADALLOM_S_STANDALONE$', 'MICROSOFT CLOUD APP SECURITY')
    'Microsoft Intune Plan 1'                    = @('^INTUNE_A', 'MICROSOFT INTUNE')
    'Azure Information Protection Plan 1'        = @('^RMS_S_PREMIUM2?$', '^RMS_S_ENTERPRISE', '^RIGHTSMANAGEMENT', 'AZURE INFORMATION PROTECTION PREMIUM', 'AZURE RIGHTS MANAGEMENT')
    'Azure Information Protection Plan 2'        = @('^RMS_S_PREMIUM2$', 'AZURE INFORMATION PROTECTION PREMIUM P2')
    'Office 365 Privileged Access Management'    = @('^PAM_ENTERPRISE', 'PRIVILEGED ACCESS MANAGEMENT')
    'Power BI Pro'                               = @('^BI_AZURE_P2$', 'POWER BI PRO')
    'Microsoft 365 Copilot'                      = @('^M365_COPILOT', 'MICROSOFT 365 COPILOT')
    'Microsoft Purview eDiscovery (Premium)'     = @('^EQUIVIO_ANALYTICS', 'ADVANCED EDISCOVERY')
    'Microsoft Purview Communication Compliance' = @('^MICROSOFT_COMMUNICATION_COMPLIANCE$', '^COMMUNICATIONS_COMPLIANCE$', 'COMMUNICATION COMPLIANCE')
    'Microsoft Purview Insider Risk Management'  = @('^INSIDER_RISK', 'INSIDER RISK MANAGEMENT')
    'Microsoft Purview Endpoint DLP'             = @('^MICROSOFTENDPOINTDLP$', 'ENDPOINT DLP')
    'Microsoft Purview Data Loss Prevention'     = @('^EXCHANGE_S_ENTERPRISE$', '^MIP_S_CLP[12]$', '^BPOS_S_DLPADDON$', 'DATA CLASSIFICATION IN MICROSOFT 365')
    'Microsoft Purview Information Barriers'     = @('^INFORMATION_BARRIERS$', 'INFORMATION BARRIERS')
    'Microsoft Purview Customer Key'             = @('^CUSTOMER_KEY$', 'CUSTOMER KEY')
    'Customer Lockbox'                           = @('^LOCKBOX_ENTERPRISE', 'CUSTOMER LOCKBOX')
    'Microsoft Defender for Identity'            = @('^ATA$', 'DEFENDER FOR IDENTITY')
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
    if ($r -match '(?i)sharepoint|onedrive') { return $null }
    Write-Verbose "Unrecognized LicenseRequirement '$r'; treating as not license gated."
    return $null
}

function Get-TenantLicenseCatalog {
    # Flattens the tenant's subscribed SKUs into a lookup set of SKU part numbers and service
    # plan tokens. Returns @() when the query fails so gating fails open (nothing gated).
    [CmdletBinding()]
    param ()
    try {
        $skus = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value
        $catalog = [System.Collections.Generic.List[string]]::new()
        foreach ($sku in @($skus)) {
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

function Test-LicenseRequirement {
    # $true when the tenant meets the requirement (or the requirement never gates, or no catalog
    # is available); $false only when the requirement is recognized and confidently unmet.
    [CmdletBinding()]
    param (
        [string] $Requirement,
        [AllowEmptyCollection()][string[]] $Catalog = @()
    )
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
