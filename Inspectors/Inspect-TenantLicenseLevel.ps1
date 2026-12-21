$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

$licenseNames = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseName.ps1')

. $licenseNames

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-TenantLicenseLevel {
    Try {
        
        $licenses = @(Get-TenantSubscribedSkusCached)

        $org_licenses = [System.Collections.ArrayList]::new()

        $messages = [System.Collections.ArrayList]::new()

        $referenceDate = Get-LicenseReferenceDate
        $unresolved = [System.Collections.ArrayList]::new()

        foreach ($license in $Licenses) {
            $message = ''

            $used = $license.ConsumedUnits
            $total = $license.PrepaidUnits.Enabled
            $remaining = $total - $used

            $product = Get-ProductDisplayName -SkuId $license.SkuId -SkuPartNumber $license.SkuPartNumber
            $licenseName = $product.Name
            $skuToken = $product.Token
            if (-not $product.Resolved) { $unresolved.Add("SKU $($skuToken)") | Out-Null }

            $serviceNames = [System.Collections.ArrayList]::new()
            $servicePlans = ($license.ServicePlans)

            foreach ($serviceplan in $servicePlans) {
                $plan = Get-ServicePlanDisplayName -ServicePlanId $serviceplan.ServicePlanId -ServicePlanName $serviceplan.ServicePlanName -ScopeSkuPartNumber $skuToken
                $serviceNames.Add($plan.Name) | Out-Null
                if (-not $plan.Resolved) { $unresolved.Add("plan $($plan.Token)") | Out-Null }
            }

            # SOTERIA-VERIFIED 2026-10-19: subscription state is reported alongside the seat counts
            # so this inventory cannot contradict the licence gate on its own evidence. The gate in
            # Resolve-LicenseGate.ps1 treats a SKU as held only when capabilityStatus is not
            # Deleted, LockedOut, or Suspended and it has at least one enabled or grace-period seat,
            # because Microsoft documents suspended units as ones that "can't be assigned".
            #   https://learn.microsoft.com/en-us/graph/api/resources/licenseunitsdetail
            # Without this column a reader sees a product listed here and a finding elsewhere saying
            # the tenant is not licensed for it, with nothing to reconcile the two.
            $capability = "$($license.CapabilityStatus)"
            $graceSeats = 0
            if ($null -ne $license.PrepaidUnits) { $graceSeats = [int]$license.PrepaidUnits.Warning }
            $usableSeats = [int]$total + $graceSeats
            $heldForGating = ($capability -notin @('Deleted', 'LockedOut', 'Suspended')) -and ($usableSeats -gt 0)

            $org_license = [PSCustomObject]@{
                'Name'               = $licenseName
                'Sku'                = $skuToken
                'Name Resolved'      = $product.Resolved
                'Consumed Licenses'  = $used
                'Remaining Licenses' = $remaining
                'Total Licenses'     = $total
                'Capability Status'  = $capability
                'Grace Seats'        = $graceSeats
                'Counts As Licensed' = $heldForGating
                'Services'           = ($serviceNames -join ',')
                'Name Reference'     = $referenceDate
            }

            $org_licenses.Add($org_license)

            #$message = "License: $($org_license.Name) SKU: $($org_license.Sku) Licenses Used: $($org_license.'Consumed Licenses') Licenses Remaining: $($org_license.'Remaining Licenses')"
            $message = [PSCustomObject]@{
                Name  = $org_license.Name
                Prop  = [PSCustomObject]@{
                    ProductSku        = $($org_license.Sku)
                    ConsumedLicenses  = $($org_license.'Consumed Licenses')
                    RemainingLicenses = $($org_license.'Remaining Licenses')
                    TotalLicenses     = $($org_license.'Total Licenses')
                    CapabilityStatus  = $($org_license.'Capability Status')
                    CountsAsLicensed  = $($org_license.'Counts As Licensed')
                }
                State = ''
            }
            $messages.Add($message) | Out-Null
        }

        if ($unresolved.Count) {
            Write-Warning "Inspect-TenantLicenseLevel: $($unresolved.Count) identifier(s) are absent from the licensing reference downloaded $($referenceDate) and are reported as raw tokens: $((@($unresolved | Sort-Object -Unique)) -join '; '). Refresh Reference/product-names-and-service-plan-identifiers.csv."
        }

        $org_licenses | Export-Csv (Join-Path $path 'TenantLicenseInfo.csv') -NoTypeInformation

        $finding.AffectedObjects = $messages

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

Return Inspect-TenantLicenseLevel
