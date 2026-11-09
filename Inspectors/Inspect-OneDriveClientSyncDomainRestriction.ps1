$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OneDriveClientSyncDomainRestriction {
    Try {
        $clientSync = Get-PnPTenantSyncClientRestriction

        If (! $clientSync.TenantRestrictionEnabled) {
            $finding.AffectedObjects = "Tenant Sync Restrictions Not Enabled. OneDrive Clients Can Sync to Any Domain."
        }
        Else {
            $result = [PSCustomObject]@{
                Name  = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization?`$select=displayName").value.displayName
                Prop  = [PSCustomObject]@{
                    AllowedDomainGUIDs = ($clientSync.AllowedDomainList.GUID) -join ','
                }
                State = ''
            }

            $finding.AffectedObjects = $result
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

return Inspect-OneDriveClientSyncDomainRestriction
