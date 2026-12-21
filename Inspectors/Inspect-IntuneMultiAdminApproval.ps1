$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate
$path = $global:deliverables_path

Function Inspect-IntuneMultiAdminApproval {
    Try {
        If (-not (Test-LicenseRequirement -Requirement 'Microsoft Intune Plan 1' -Catalog @(Get-TenantLicenseCatalogCached))) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = "Licensing - $($finding.FindingName)"
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Intune Plan 1'
                        'Recommendation'  = "Acquire $('Microsoft Intune Plan 1') to enable this capability, then re-run this inspector."
                    }
                    State = ''
                }) | Out-Null
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'
            Return $finding
        }
        $MAACategoryRisk = [ordered]@{
            remoteActions = "Critical"
            apps          = "High"
            scripts       = "High"
            filters       = "Medium"
        }

        $MAACategoryLabels = @{
            remoteActions = "Remote Actions (Wipe / Retire / Delete)"
            apps          = "Apps"
            scripts       = "Scripts"
            filters       = "Filters"
        }

        function Invoke-PagedGraphRequest {
            param([string]$Uri)

            $results = [System.Collections.Generic.List[object]]::new()
            do {
                $response = Invoke-MgGraphRequest -Method GET -Uri $Uri
                if ($response.value) { $results.AddRange($response.value) }
                $Uri = $response.'@odata.nextLink'
            } while ($Uri)

            return $results
        }

        function Resolve-RiskRating {
            param([string[]]$UnprotectedRisks)

            if ($UnprotectedRisks -contains "Critical") { return "Critical" }
            if ($UnprotectedRisks -contains "High") { return "High" }
            return "Medium"
        }

        $maaPolicies = Invoke-PagedGraphRequest -Uri "/beta/deviceManagement/operationApprovalPolicies"

        $coveredCategories = [System.Collections.Generic.HashSet[string]]::new()

        foreach ($policy in $maaPolicies) {
            $policyType = $policy.policyType

            switch ($policyType) {
                { $_ -in @(
                        "deviceAction",
                        "deviceWipe",
                        "deviceRetire",
                        "deviceRetireNonCompliant",
                        "deviceDelete",
                        "deviceLock",
                        "deviceErase",
                        "deviceDisableActivationLock",
                        "deviceResetPasscode",
                        "deviceSecurityAction"
                    ) } {
                    $coveredCategories.Add("remoteActions") | Out-Null
                }

                "app" {
                    $coveredCategories.Add("apps") | Out-Null
                }

                "script" {
                    $coveredCategories.Add("scripts") | Out-Null
                }

                "filter" {
                    $coveredCategories.Add("filters") | Out-Null
                }

                { $_ -in @(
                        "compliancePolicy",
                        "configurationPolicy",
                        "appProtectionPolicy",
                        "policySet",
                        "endpointSecurityPolicy",
                        "role",
                        "windowsEnrollment",
                        "autopilot",
                        "windows365",
                        "deviceEnrollment",
                        "deviceUpdate",
                        "enrollmentRestriction",
                        "tenantConfiguration",
                        "tunnel",
                        "endpointPrivilegeManagement",
                        "operationApprovalPolicy"
                    ) } {
                    Write-Host "  [*] MAA policy found for '$policyType' - not mapped to a tracked risk category." -ForegroundColor DarkGray
                }

                { $_ -in @("unknown", "unknownFutureValue") } {
                    Write-Host "  [?] MAA policy has policyType '$policyType' - unknown or future value, skipping." -ForegroundColor DarkYellow
                }

                default {
                    Write-Host "  [?] Unrecognised MAA policyType '$policyType' - skipping category mapping." -ForegroundColor DarkYellow
                }
            }
        }

        $gaps = [System.Collections.Generic.List[object]]::new()

        if ($maaPolicies.Count -eq 0) {
            foreach ($category in $MAACategoryRisk.Keys) {
                $gaps.Add([PSCustomObject]@{
                        Category    = $MAACategoryLabels[$category]
                        CategoryKey = $category
                        GapType     = "Not Configured"
                        Risk        = $MAACategoryRisk[$category]
                    })
            }
        }
        else {
            Write-Host "  [*] Found $($maaPolicies.Count) MAA policy/policies. Checking coverage..." -ForegroundColor Cyan

            foreach ($category in $MAACategoryRisk.Keys) {
                if (-not $coveredCategories.Contains($category)) {
                    $gaps.Add([PSCustomObject]@{
                            Category    = $MAACategoryLabels[$category]
                            CategoryKey = $category
                            GapType     = "Missing Coverage"
                            Risk        = $MAACategoryRisk[$category]
                        })
                }
            }
        }

        If ($gaps.Count -gt 0) {
            $unprotectedRisks = $gaps | ForEach-Object { $_.Risk }
            $dynamicRiskRating = Resolve-RiskRating -UnprotectedRisks $unprotectedRisks

            $reportObjects = $gaps | ForEach-Object {
                [PSCustomObject]@{
                    Name  = $_.Category
                    Prop  = @{
                        GapType = $_.GapType
                        Risk    = $_.Risk
                    }
                    State = $_.Risk
                }
            }

            $finding.AffectedObjects = $reportObjects
            If ($dynamicRiskRating -eq 'Unlicensed') { Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Intune Plan 1'; Return $finding }
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-IntuneMultiAdminApproval
