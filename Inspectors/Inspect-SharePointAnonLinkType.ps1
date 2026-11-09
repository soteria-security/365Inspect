$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SharePointAnonLinkType {
    Try {
        $tenant = Get-PnPTenant

        $anonymousScopes = @(
            @{ Name = 'Tenant-wide'; Capability = [string]$tenant.SharingCapability }
            @{ Name = 'SharePoint sites'; Capability = [string]$tenant.CoreSharingCapability }
            @{ Name = 'OneDrive'; Capability = [string]$tenant.OneDriveSharingCapability }
        ) | Where-Object { $_.Capability -eq 'ExternalUserAndGuestSharing' }

        If (@($anonymousScopes).Count -gt 0) {
            $filelinkType = $tenant.FileAnonymousLinkType
            $folderlinkType = $tenant.FolderAnonymousLinkType

            $permissions = [System.Collections.Generic.List[Object]]::new()
            $permissions.Add("Anonymous ('Anyone') links are permitted on: $((@($anonymousScopes).Name) -join ', ')")
            $permissions.Add("Anonymous file link permissions: $filelinkType")
            $permissions.Add("Anonymous folder link permissions: $folderlinkType")

            $finding.AffectedObjects = $permissions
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

return Inspect-SharePointAnonLinkType
