$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-UnauthenticatedSenderSafetyTip {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        If (($tenantLicense.ServicePlanName -match "ATP_ENTERPRISE") -or ($tenantLicense.ServicePlanName -match "THREAT_INTELLIGENCE")) {
            $disabledPolicies = [System.Collections.Generic.List[Object]]::new()
            $policies = Get-AntiPhishPolicy

            ForEach ($policy in $policies) {
                If (($policy.EnableUnauthenticatedSender -eq $false) -and ($policy.ImpersonationProtectionState -eq $true)) {
                    $disabledPolicies.Add("Unauthenticated Sender Safety Tips disabled in policy $($policy.Id)")
                }
            }

            $finding.AffectedObjects = $disabledPolicies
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

return Inspect-UnauthenticatedSenderSafetyTip
