$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

# Disconnect Exchange to account for Security and Compliance PowerShell always returning $false - https://learn.microsoft.com/en-us/purview/audit-log-enable-disable#verify-the-auditing-status-for-your-organization
#Disconnect-ExchangeOnline

Function Inspect-AuditLogSearchEnabled {
    # Connect to Exchange Online only
    #Connect-ExchangeOnline -UserPrincipalName @($UserPrincipalName) -ShowBanner:$false
    Try {
        $ualIngestion = (Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled
        If ($null -eq $ualIngestion) {
            Write-Warning "Inspect-AuditLogSearchEnabled: UnifiedAuditLogIngestionEnabled was not returned; unified audit log state could not be determined."
            Return $null
        }

        If ($ualIngestion -eq $false) {
            $finding.AffectedObjects = $ualIngestion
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
        Return $null
    }
}

return Inspect-AuditLogSearchEnabled
