$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MDOPromptInjectionProtection {
    Try {
        # Defender for Office 365 Plan 2 service plans; Plan 1 (ATP_ENTERPRISE) does
        # not include prompt injection protection.
        $planNames = @('THREAT_INTELLIGENCE', 'THREAT_INTELLIGENCE_GOV')

        $uri = "https://graph.microsoft.com/v1.0/subscribedSkus"
        $skus = [System.Collections.Generic.List[Object]]::new()
        Try {
            $resp = Invoke-MgGraphRequest -Uri $uri -Method GET -ErrorAction Stop
            if ($resp.value) { $skus.AddRange($resp.value) }
            $nextLink = $resp.'@odata.nextLink'
            while ($nextLink) {
                $resp = Invoke-MgGraphRequest -Uri $nextLink -Method GET -ErrorAction Stop
                if ($resp.value) { $skus.AddRange($resp.value) }
                $nextLink = $resp.'@odata.nextLink'
            }
        } Catch { Return $null }

        if ($skus.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $eligibleSkus = [System.Collections.Generic.List[Object]]::new()

        foreach ($sku in $skus) {
            $mdoPlans = @($sku.servicePlans | Where-Object { $planNames -contains $_.servicePlanName })
            if ($mdoPlans.Count -gt 0) { $eligibleSkus.Add($sku) }
        }

        if ($eligibleSkus.Count -gt 0) {
            foreach ($sku in $eligibleSkus) {
                $rows.Add([PSCustomObject]@{
                        Name  = "$($sku.skuPartNumber)"
                        Prop  = [PSCustomObject]@{
                            'ServicePlan'   = 'Microsoft Defender for Office 365 (Plan 2)'
                            'EnabledUnits'  = $sku.prepaidUnits.enabled
                            'ConsumedUnits' = $sku.consumedUnits
                            'Action'        = 'Verify Prompt Injection Protection detections in Threat Explorer or Advanced Hunting'
                        }
                        State = ''
                    })
            }
            $discriminator = 'LicensedVerifyDetections'
            $tokenCount = $eligibleSkus.Count
        }
        else {
            $rows.Add([PSCustomObject]@{
                    Name  = 'Tenant licensing'
                    Prop  = [PSCustomObject]@{
                        'DefenderForOffice365Plan2' = 'Not present in any subscribed SKU'
                        'SubscribedSkusEvaluated'   = $skus.Count
                        'Implication'               = 'Prompt injection protection for email does not apply to this tenant'
                    }
                    State = ''
                })
            $discriminator = 'NotLicensedForProtection'
            $tokenCount = 0
        }

        $finding.AffectedObjects = $rows

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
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

Return Inspect-MDOPromptInjectionProtection
