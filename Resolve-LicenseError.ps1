# SOTERIA-VERIFIED: Core PowerShell only (PSObject property inspection, -match). No Az/Graph/
# Exchange/Teams/SharePoint/PnP cmdlets. No Invoke-Expression or runtime evaluation of externally
# sourced strings.
#
# Recognizes an API failure that means "this tenant cannot use the capability" as distinct from
# "this app is not permitted to read it".
#
# A SKU check against subscribedSkus is necessary but not sufficient. Two conditions get past it:
#
#   1. The service plan is present but the tenant was never onboarded. Microsoft Defender for
#      Identity returns 403 "Tenant is not onboarded to Microsoft Defender for Identity. After
#      license is purchased, first login to portal and sensor are required."
#   2. The capability is gated on something the SKU list does not express. Entra Identity
#      Protection returns 403 "Your tenant is not licensed for this feature." on riskyAgents for a
#      tenant that does hold the expected plan.
#
# Both are procurement or onboarding states, not misconfigurations, so the inspector should fire
# its Unlicensed outcome (Review Required, weight 0) rather than throw and land in the error log.
#
# The message test is deliberately narrow. An authorization 403 ("Application is not authorized to
# perform this operation. Application must have one of the following scopes: ...") must NOT match,
# because that is a real defect in the app registration and has to surface as an error. Widening
# this pattern to all 403s would silently convert every missing permission into a licensing gap.
#
# Dot-sourced like Write-ErrorLog.ps1:
#   $licenseError = "$((Get-Item $PSScriptRoot).Parent.FullName)\Resolve-LicenseError.ps1"
#   . $licenseError

$script:LicenseBlockedPattern = '(?i)(licen[cs]|subscription|not\s+entitled|not\s+onboarded|SubscriptionRequired|PaymentRequired|add-?on|trial\s+has\s+expired)'

function Get-ApiErrorStatus {
    [CmdletBinding()]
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

function Test-LicenseBlockedError {
    [CmdletBinding()]
    param($ErrorRecord)

    if ($null -eq $ErrorRecord) { return $false }

    $status = Get-ApiErrorStatus -ErrorRecord $ErrorRecord
    $detail = "$ErrorRecord"

    if ($status -eq 402) { return $true }
    if ($status -in @(400, 403) -and $detail -match $script:LicenseBlockedPattern) { return $true }
    return $false
}
