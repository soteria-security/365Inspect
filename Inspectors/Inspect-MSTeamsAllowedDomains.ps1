$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MSTeamsAllowedDomains {
    Try {
        $configuration = Get-CsTenantFederationConfiguration

        If (($configuration.AllowedDomains -like "*AllowAllKnownDomains*") -and ($configuration.AllowFederatedUsers -eq $true)) {
            $finding.AffectedObjects = "All Domains Allowed"
        }

        If (($configuration.AllowedDomains -like "*AllowAllKnownDomains*") -and ($configuration.AllowFederatedUsers -eq $false)) {
            $finding.AffectedObjects = "All External Domains Blocked"
        }

        If ($configuration.AllowedDomains -Like "Domain=*") {
            $finding.AffectedObjects = "Allowed domains: $($configuration.AllowedDomains)"
        }

        If ($configuration.BlockedDomains) {
            $finding.AffectedObjects = "Blocked domains: $($configuration.BlockedDomains)"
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

return Inspect-MSTeamsAllowedDomains
