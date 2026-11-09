$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SharePointAnonLinkPermission {
    Try {
        $tenant = Get-PnPTenant

        # Only applicable when anonymous ("Anyone") links are permitted.
        If ($tenant.SharingCapability -eq 'ExternalUserAndGuestSharing') {
            $fileLink = [string]$tenant.FileAnonymousLinkType
            $folderLink = [string]$tenant.FolderAnonymousLinkType

            # Compliant when both file and folder anonymous links are limited to view only.
            If (($fileLink -ne 'View') -or ($folderLink -ne 'View')) {
                $finding.AffectedObjects = "Anonymous (Anyone) link permissions are not limited to view only - FileAnonymousLinkType: $($fileLink), FolderAnonymousLinkType: $($folderLink)"
            }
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

return Inspect-SharePointAnonLinkPermission
