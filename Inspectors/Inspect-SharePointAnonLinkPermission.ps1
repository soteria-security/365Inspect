$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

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
                $finding.AffectedObjects.Add([PSCustomObject]@{
                        Name  = 'Anonymous (Anyone) Link Permissions'
                        Prop  = [PSCustomObject]@{
                            'SharingCapability'       = $tenant.SharingCapability
                            'FileAnonymousLinkType'   = if ([string]::IsNullOrWhiteSpace($fileLink)) { 'Not Set' } else { $fileLink }
                            'FolderAnonymousLinkType' = if ([string]::IsNullOrWhiteSpace($folderLink)) { 'Not Set' } else { $folderLink }
                            'ExpectedValue'           = 'View'
                        }
                        State = ''
                    })

            }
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
        Throw
    }
}

Return Inspect-SharePointAnonLinkPermission
