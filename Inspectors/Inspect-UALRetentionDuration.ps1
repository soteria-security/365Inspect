$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-UALRetentionDuration {
    Try {
        If ($null -ne (Get-UnifiedAuditLogRetentionPolicy)) {
            $policies = Get-UnifiedAuditLogRetentionPolicy

            $returnedPolicies = [System.Collections.Generic.List[Object]]::new()

            foreach ($policy in $policies) {
                If (($policy.RetentionDuration -ne 'TwelveMonths') -and ($policy.RetentionDuration -ne 'TenYears') -and ($policy.Enabled -eq $true)) {
                    $returnedPolicies.Add("Policy $($policy.Name) retention period set to $($policy.RetentionDuration)")
                }
            }

            $finding.AffectedObjects = $returnedPolicies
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

Return Inspect-UALRetentionDuration
