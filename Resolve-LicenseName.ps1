$script:ZeroWidthSpace = [string][char]0x200B

$script:SupersededBrands = @(
    'Azure Active Directory',
    'Power Virtual Agents'
)

$script:LicenseReference = $null

function Get-LicenseReferencePath {
    [CmdletBinding()]
    param ()
    return (Join-Path $PSScriptRoot (Join-Path 'Reference' 'product-names-and-service-plan-identifiers.csv'))
}

function ConvertTo-CleanLicenseToken {
    [CmdletBinding()]
    param ([string] $Value)
    $v = "$Value".Replace($script:ZeroWidthSpace, '').Trim()
    return $v
}

function Get-LicenseNameScore {
    [CmdletBinding()]
    param (
        [string] $Candidate,
        [string] $Token,
        [int] $Frequency = 1
    )

    $c = "$Candidate".Trim()
    if (-not $c) { return -1000 }

    $score = 0.0
    if ($c -ceq "$Token".Trim()) { $score -= 30 }
    if ($c -match '^(?i)RETIRED\s*-') { $score -= 500 }
    if ($c -match '^(?i)DO\s+NOT\s+USE\s*-') { $score -= 500 }

    $letters = ($c -replace '[^A-Za-z]', '')
    if ($letters.Length -ge 2 -and $c -cnotmatch '[a-z]') { $score -= 100 }
    elseif ($c -cmatch '\b[A-Z]{4,}\b') { $score -= 40 }

    if ($c -match '(?i)\b(microsoft)\s+microsoft\b') { $score -= 80 }
    foreach ($brand in $script:SupersededBrands) {
        if ($c -match "(?i)$([regex]::Escape($brand))") { $score -= 60 }
    }
    if ($c -match '(?i)microsoft entra') { $score += 10 }
    if ($c -cmatch '^[A-Z]' -and $c -cmatch '[a-z]') { $score += 20 }

    $score += [Math]::Min($Frequency, 20) * 0.5
    return $score
}

function Select-LicenseName {
    [CmdletBinding()]
    param (
        $Candidates,
        [string] $Token,
        [string] $ScopeSku = ''
    )

    $scored = foreach ($candidate in @($Candidates)) {
        $inScope = 0
        if ($ScopeSku -and @($candidate.Skus) -contains $ScopeSku) { $inScope = 1 }
        [PSCustomObject]@{
            Name    = "$($candidate.Name)"
            Count   = [int]$candidate.Count
            Length  = "$($candidate.Name)".Length
            InScope = $inScope
            Score   = Get-LicenseNameScore -Candidate $candidate.Name -Token $Token -Frequency ([int]$candidate.Count)
        }
    }

    $ranked = @(@($scored) | Sort-Object -Property @{ Expression = 'Score'; Descending = $true },
        @{ Expression = 'Count'; Descending = $true },
        @{ Expression = 'InScope'; Descending = $true },
        @{ Expression = 'Length'; Descending = $true },
        @{ Expression = 'Name'; Descending = $false })
    if (-not $ranked.Count) { return '' }
    if ($ranked[0].Score -le -1000) { return '' }
    return "$($ranked[0].Name)"
}

function Repair-LicenseNameText {
    [CmdletBinding()]
    param ([string] $Value)
    $v = "$Value".Trim()
    if (-not $v) { return $v }
    $open = ([regex]::Matches($v, '\(')).Count
    $close = ([regex]::Matches($v, '\)')).Count
    if ($close -gt $open -and $v.EndsWith(')')) { $v = $v.Substring(0, $v.Length - 1).Trim() }
    return $v
}

function Get-LicenseReference {
    [CmdletBinding()]
    param ([switch] $Force)

    if ($script:LicenseReference -and -not $Force) { return $script:LicenseReference }

    $path = Get-LicenseReferencePath
    $metaPath = [IO.Path]::ChangeExtension($path, 'json')

    $reference = [PSCustomObject]@{
        Available    = $false
        Downloaded   = ''
        Source       = ''
        RowCount     = 0
        ProductNames = @{}
        PlanNames    = @{}
    }

    if (-not (Test-Path -LiteralPath $path)) {
        Write-Warning "Licence name reference not found at $path. Product and service plan names will fall back to the raw identifiers."
        $script:LicenseReference = $reference
        return $reference
    }

    if (Test-Path -LiteralPath $metaPath) {
        try {
            $meta = Get-Content -LiteralPath $metaPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $reference.Downloaded = "$($meta.downloaded)"
            $reference.Source = "$($meta.source)"
        }
        catch { Write-Warning "Could not read licence reference metadata: $($_.Exception.Message)" }
    }

    $rows = @(Import-Csv -LiteralPath $path -Encoding UTF8)
    $reference.RowCount = $rows.Count

    $products = @{}
    $plans = @{}

    foreach ($row in $rows) {
        $skuGuid = (ConvertTo-CleanLicenseToken "$($row.GUID)").ToLowerInvariant()
        $skuToken = ConvertTo-CleanLicenseToken "$($row.String_Id)"
        $productName = Repair-LicenseNameText "$($row.Product_Display_Name)"

        if ($skuGuid) {
            if (-not $products.ContainsKey($skuGuid)) { $products[$skuGuid] = @{} }
            if ($productName) {
                if (-not $products[$skuGuid].ContainsKey($productName)) {
                    $products[$skuGuid][$productName] = [PSCustomObject]@{ Name = $productName; Count = 0; Skus = @() }
                }
                $products[$skuGuid][$productName].Count++
            }
        }

        $planGuid = (ConvertTo-CleanLicenseToken "$($row.Service_Plan_Id)").ToLowerInvariant()
        $planToken = ConvertTo-CleanLicenseToken "$($row.Service_Plan_Name)"
        $planName = Repair-LicenseNameText "$($row.Service_Plans_Included_Friendly_Names)"

        if ($planGuid) {
            if (-not $plans.ContainsKey($planGuid)) { $plans[$planGuid] = @{} }
            if ($planName) {
                if (-not $plans[$planGuid].ContainsKey($planName)) {
                    $plans[$planGuid][$planName] = [PSCustomObject]@{ Name = $planName; Count = 0; Skus = @(); Token = $planToken }
                }
                $plans[$planGuid][$planName].Count++
                if ($skuToken -and @($plans[$planGuid][$planName].Skus) -notcontains $skuToken) {
                    $plans[$planGuid][$planName].Skus += $skuToken
                }
            }
        }
    }

    $reference.ProductNames = $products
    $reference.PlanNames = $plans
    $reference.Available = [bool]$rows.Count
    $script:LicenseReference = $reference
    return $reference
}

function Get-LicenseReferenceDate {
    [CmdletBinding()]
    param ()
    return "$((Get-LicenseReference).Downloaded)"
}

function Get-ProductDisplayName {
    [CmdletBinding()]
    param (
        [string] $SkuId,
        [string] $SkuPartNumber
    )

    $token = ConvertTo-CleanLicenseToken $SkuPartNumber
    $reference = Get-LicenseReference
    $guid = (ConvertTo-CleanLicenseToken $SkuId).ToLowerInvariant()

    $resolved = ''
    if ($guid -and $reference.ProductNames.ContainsKey($guid)) {
        $resolved = Select-LicenseName -Candidates @($reference.ProductNames[$guid].Values) -Token $token
    }

    if ($resolved) {
        return [PSCustomObject]@{ Name = $resolved; Token = $token; Resolved = $true }
    }
    return [PSCustomObject]@{ Name = $token; Token = $token; Resolved = $false }
}

function Get-ServicePlanDisplayName {
    [CmdletBinding()]
    param (
        [string] $ServicePlanId,
        [string] $ServicePlanName,
        [string] $ScopeSkuPartNumber = ''
    )

    $token = ConvertTo-CleanLicenseToken $ServicePlanName
    $reference = Get-LicenseReference
    $guid = (ConvertTo-CleanLicenseToken $ServicePlanId).ToLowerInvariant()
    $scope = ConvertTo-CleanLicenseToken $ScopeSkuPartNumber

    $resolved = ''
    if ($guid -and $reference.PlanNames.ContainsKey($guid)) {
        $resolved = Select-LicenseName -Candidates @($reference.PlanNames[$guid].Values) -Token $token -ScopeSku $scope
    }

    if ($resolved) {
        return [PSCustomObject]@{ Name = $resolved; Token = $token; Resolved = $true }
    }
    return [PSCustomObject]@{ Name = $token; Token = $token; Resolved = $false }
}
