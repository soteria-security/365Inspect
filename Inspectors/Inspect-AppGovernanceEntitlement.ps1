$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AppGovernanceEntitlement {
    Try {
        $skus = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/subscribedSkus").Value

        $appGovPlanIds   = @("0a5f63c0-b750-4f38-a71c-4fc0d58b89e2")
        $appGovPlanNames = @("Microsoft 365 Defender App Governance", "MICROSOFT_DEFENDER_APP_GOVERNANCE")

        $entitled = $false
        ForEach ($sku in $skus) {
            ForEach ($plan in $sku.servicePlans) {
                If (($appGovPlanIds -contains $plan.servicePlanId) -or ($appGovPlanNames -contains $plan.servicePlanName)) {
                    If ($plan.provisioningStatus -eq "Success") { $entitled = $true }
                }
            }
        }

        If (-not $entitled) {
            $finding.AffectedObjects.Add(
                [PSCustomObject]@{
                    Name  = "App Governance Entitlement"
                    Prop  = [PSCustomObject]@{
                        'Status'      = 'Not licensed'
                        'Expected'    = 'Microsoft Defender for Cloud Apps App Governance add-on provisioned'
                        'Impact'      = 'No runtime OAuth app detection or policy-based response available'
                    }
                    State = ''
                }
            ) | Out-Null

        }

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

Return Inspect-AppGovernanceEntitlement
