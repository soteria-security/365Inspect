# SOTERIA-VERIFIED: Core PowerShell only (Get-ChildItem, Get-Content, ConvertFrom-Json, Sort-Object,
# hashtables, regex). No Az/Graph/Exchange/Teams/SharePoint/PnP cmdlets. No Invoke-Expression and no
# runtime evaluation of JSON-sourced strings.
#
# Framework mapping engine: joins the control mappings declared in Inspectors\<name>.json to the
# per-inspector run results, and emits the payload the report template reads from
# REPORT_DATA.framework_mapping.
#
# Every inspector declares a Frameworks array of { Name, Version, Controls[] }. A control is
# evidenced by every inspector that maps to it, so the verdict for a control is a roll-up of how
# those inspectors actually ended. The rules are the ones the report states in its own explanatory
# note, and they are deliberately conservative:
#
#   failed       - at least one mapped check raised a confirmed finding
#   satisfied    - every mapped check passed
#   inconclusive - no mapped check passed and none failed (all gated, errored, skipped, or warning)
#   partial      - some mapped checks passed, none failed, the rest were not evaluated
#
# A check that was never evaluated can never produce a pass. Treating a skipped or errored check as
# evidence of compliance is the one failure mode that would make this table dangerous, so the
# inconclusive verdict exists specifically to keep those out of the satisfied count.
#
# Coverage is evidentiary, not certification. Only controls that at least one inspector maps to
# appear here, and only controls with at least one evaluated check are emitted, so a run narrowed
# with -SelectedInspectors reports on what it actually measured instead of implying the rest failed.
#
# Dot-sourced like Resolve-AssessmentScore.ps1:
#   . "$PSScriptRoot\Resolve-FrameworkMapping.ps1"

# Chip status drives the colour in the report; reason drives the tooltip label. Both vocabularies
# are fixed by the template (.adv-chip-* CSS classes and ADV_REASON_LABEL).
$script:FrameworkCheckStatus = @{
    'finding' = 'fail'
    'clean'   = 'pass'
    'review'  = 'warning'
    'gated'   = 'warning'
    'info'    = 'warning'
    'error'   = 'unknown'
    'skipped' = 'unknown'
    'absent'  = 'unknown'
}

function Get-ControlSortKey([string]$ControlId) {
    # Control identifiers mix numeric and alphabetic runs ('4.1', '12.2', 'AC-3', 'AC-17'). A plain
    # string sort puts 12.2 before 4.1 and AC-17 before AC-3, so pad every numeric run instead.
    $key = ''
    foreach ($part in [regex]::Matches("$ControlId", '\d+|\D+')) {
        $value = $part.Value
        if ($value -match '^\d+$') { $key += $value.PadLeft(6, '0') }
        else { $key += $value.ToLowerInvariant() }
    }
    return $key
}

function Resolve-FrameworkCheckReason {
    # Translates one inspector's run result into a check reason. The finding is only consulted when
    # the inspector actually produced one.
    param(
        [string] $Result,
        $Finding
    )

    switch ($Result) {
        'Clean'   { return 'clean' }
        'Error'   { return 'error' }
        'Skipped' { return 'skipped' }
        'Finding' {
            if ($null -eq $Finding) { return 'finding' }

            $isGated = ($Finding.PSObject.Properties.Name -contains 'LicenseGated') -and $Finding.LicenseGated
            if ($isGated) { return 'gated' }

            # Same fallback the score and the HTML severity badge use: runtime RiskRating when the
            # inspector set one, otherwise the static Impact.
            $rating = if ([string]::IsNullOrWhiteSpace([string]$Finding.RiskRating)) { [string]$Finding.Impact } else { [string]$Finding.RiskRating }
            switch ("$rating".Trim()) {
                'Review Required' { return 'review' }
                'Informational'   { return 'info' }
                default           { return 'finding' }
            }
        }
    }
    return 'absent'
}

function Resolve-ControlVerdict([object[]]$Checks) {
    $statuses = @($Checks | ForEach-Object { $_.status })
    if ($statuses -contains 'fail') { return 'failed' }

    $passes = @($statuses | Where-Object { $_ -eq 'pass' }).Count
    if ($passes -eq 0) { return 'inconclusive' }
    if ($passes -eq $statuses.Count) { return 'satisfied' }
    return 'partial'
}

function Get-FrameworkMapping {
    # $InspectorRuns elements: [pscustomobject]@{ Inspector; Impact; Service; Result }
    # $Findings are the aggregated findings, each stamped with InspectorScript.
    # $InspectorRoot is the Inspectors folder; metadata is re-read from it because inspectors that
    # ran clean produce no finding and therefore carry no mapping into $Findings.
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $InspectorRuns,
        [AllowEmptyCollection()][object[]] $Findings = @(),
        [Parameter(Mandatory)][string] $InspectorRoot
    )

    if (-not (Test-Path -LiteralPath $InspectorRoot)) {
        Write-Verbose "Framework mapping skipped: inspector root not found at $InspectorRoot"
        return $null
    }

    $runByInspector = @{}
    foreach ($run in $InspectorRuns) {
        if ($null -eq $run -or [string]::IsNullOrWhiteSpace([string]$run.Inspector)) { continue }
        $runByInspector["$($run.Inspector)"] = $run
    }

    $findingByInspector = @{}
    foreach ($finding in $Findings) {
        if ($null -eq $finding) { continue }
        $name = "$($finding.InspectorScript)"
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        if (-not $findingByInspector.ContainsKey($name)) { $findingByInspector[$name] = $finding }
    }

    # frameworkKey -> @{ name; version; controls = @{ controlId -> @{ title; checks } } }
    $frameworks = [ordered]@{}
    $unmapped = [System.Collections.Generic.List[Object]]::new()
    $evaluated = 0

    foreach ($metaFile in (Get-ChildItem -Path (Join-Path $InspectorRoot '*.json') -File | Sort-Object Name)) {
        $inspector = $metaFile.BaseName

        try { $meta = Get-Content -Raw -LiteralPath $metaFile.FullName | ConvertFrom-Json -ErrorAction Stop }
        catch {
            Write-Verbose "Framework mapping: could not parse $($metaFile.Name): $($_.Exception.Message)"
            continue
        }
        if ($null -eq $meta -or [string]::IsNullOrWhiteSpace("$($meta.FindingName)")) { continue }

        $run = $runByInspector[$inspector]
        $result = if ($null -ne $run) { "$($run.Result)" } else { '' }
        $reason = Resolve-FrameworkCheckReason -Result $result -Finding $findingByInspector[$inspector]
        if ($reason -ne 'absent') { $evaluated++ }

        $check = [ordered]@{
            id     = $inspector
            status = $script:FrameworkCheckStatus[$reason]
            reason = $reason
            title  = "$($meta.FindingName)"
        }

        $mapped = $false
        foreach ($fw in @($meta.Frameworks)) {
            if ($null -eq $fw) { continue }
            $fwName = "$($fw.Name)".Trim()
            if ([string]::IsNullOrWhiteSpace($fwName)) { continue }
            $fwVersion = "$($fw.Version)".Trim()
            $fwKey = "$fwName|$fwVersion"

            if (-not $frameworks.Contains($fwKey)) {
                $frameworks[$fwKey] = @{ name = $fwName; version = $fwVersion; controls = [ordered]@{} }
            }
            $controlMap = $frameworks[$fwKey].controls

            foreach ($control in @($fw.Controls)) {
                if ($null -eq $control) { continue }
                $controlId = "$($control.Control)".Trim()
                if ([string]::IsNullOrWhiteSpace($controlId)) { continue }
                $mapped = $true

                if (-not $controlMap.Contains($controlId)) {
                    $controlMap[$controlId] = @{
                        title  = "$($control.ControlName)".Trim()
                        checks = [System.Collections.Generic.List[Object]]::new()
                    }
                }
                elseif ([string]::IsNullOrWhiteSpace($controlMap[$controlId].title)) {
                    $controlMap[$controlId].title = "$($control.ControlName)".Trim()
                }

                # One inspector can list the same control twice across framework revisions.
                if (-not ($controlMap[$controlId].checks | Where-Object { $_.id -eq $inspector })) {
                    $controlMap[$controlId].checks.Add($check) | Out-Null
                }
            }
        }

        if (-not $mapped -and $reason -ne 'absent') {
            $unmapped.Add($check) | Out-Null
        }
    }

    if ($evaluated -eq 0 -or $frameworks.Count -eq 0) {
        Write-Verbose 'Framework mapping skipped: no evaluated inspectors carry control mappings.'
        return $null
    }

    $totals = [ordered]@{ satisfied = 0; partial = 0; failed = 0; inconclusive = 0 }
    $frameworkList = [System.Collections.Generic.List[Object]]::new()

    foreach ($fwKey in @($frameworks.Keys)) {
        $fw = $frameworks[$fwKey]
        $counts = [ordered]@{ satisfied = 0; partial = 0; failed = 0; inconclusive = 0 }
        $controlList = [System.Collections.Generic.List[Object]]::new()

        $orderedIds = @($fw.controls.Keys) | Sort-Object { Get-ControlSortKey $_ }
        foreach ($controlId in $orderedIds) {
            $control = $fw.controls[$controlId]
            $checks = @($control.checks)

            # A control whose every mapped check sat out this run was not measured, so reporting a
            # verdict for it would be an invention.
            if (-not ($checks | Where-Object { $_.reason -ne 'absent' })) { continue }

            $verdict = Resolve-ControlVerdict $checks
            $counts[$verdict]++
            $totals[$verdict]++

            $controlList.Add([ordered]@{
                id      = $controlId
                title   = if ($control.title) { $control.title } else { $controlId }
                verdict = $verdict
                checks  = @($checks | Sort-Object { $_.id })
            }) | Out-Null
        }

        if ($controlList.Count -eq 0) { continue }

        $frameworkList.Add([ordered]@{
            name     = $fw.name
            version  = $fw.version
            note     = "$($controlList.Count) control(s) in this framework are mapped to 365Inspect checks. Controls with no mapped check are out of scope for automated tenant inspection and are not listed."
            counts   = $counts
            controls = $controlList.ToArray()
        }) | Out-Null
    }

    if ($frameworkList.Count -eq 0) { return $null }

    $sortedFrameworks = @($frameworkList | Sort-Object { $_.name }, { $_.version })

    $countsOut = [ordered]@{
        frameworks   = $sortedFrameworks.Count
        satisfied    = $totals.satisfied
        partial      = $totals.partial
        failed       = $totals.failed
        inconclusive = $totals.inconclusive
    }

    return [ordered]@{
        counts     = $countsOut
        frameworks = $sortedFrameworks
        unmapped   = @($unmapped | Sort-Object { $_.id })
    }
}
