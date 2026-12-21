$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-RestrictedSharePointSearchRetirement {
    Try {
        # Restricted SharePoint Search (RSS) mode is read with Get-PnPTenantRestrictedSearchMode, whose
        # mode is Enabled or Disabled (RSS is Disabled by default). RSS is retiring (MC1395311), so flag
        # tenants that still rely on it. The return shape is normalized defensively.
        $modeRaw = Get-PnPTenantRestrictedSearchMode
        $modeStr = if ($null -eq $modeRaw) { '' }
        elseif ($modeRaw -is [string]) { $modeRaw }
        elseif ($modeRaw.RestrictedSearchMode) { [string]$modeRaw.RestrictedSearchMode }
        elseif ($modeRaw.Mode) { [string]$modeRaw.Mode }
        else { "$modeRaw" }

        If ($modeStr -match 'Enabled') {
            $count = 0
            $errorMark = $Error.Count
            Try {
                $allowed = Get-PnPTenantRestrictedSearchAllowedList
                If ($allowed) { $count = @($allowed).Count }
            }
            Catch {
                Write-Warning "Get-PnPTenantRestrictedSearchAllowedList unavailable: $($_.Exception.Message)"
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            $finding.AffectedObjects = "Restricted SharePoint Search is enabled at the tenant level (RestrictedSearchMode: $($modeStr); allowed-list sites: $($count)). RSS is retiring; migrate to Restricted Content Discovery (RCD) before retirement."
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-RestrictedSharePointSearchRetirement
