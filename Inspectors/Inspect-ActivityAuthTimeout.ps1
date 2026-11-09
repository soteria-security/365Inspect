$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-ActivityAuthTimeout {
    Try {
        $currentPolicy = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/activityBasedTimeoutPolicies?`$filter=isOrganizationDefault eq true").Value

        If ($currentPolicy) {
            $policySettings = ($currentPolicy.definition | ConvertFrom-Json -Depth 5).activityBasedTimeoutPolicy.applicationPolicies

            $result = [PSCustomObject]@{
                PolicyName        = $currentPolicy.displayName
                InactivityTimeout = $policySettings.webSessionIdleTimeout
                IsDefault         = $currentPolicy.isOrganizationDefault
            }

            $finding.AffectedObjects = "$($result.PolicyName) is set as the organization default with an inactivity timeout of $($result.InactivityTimeout)."
        }`
            Else {
            $finding.AffectedObjects = "No configured Activity Timeout Policies were found"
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

Return Inspect-ActivityAuthTimeout
