$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SharePointDefaultLinkPermission {
    Try {
        $tenant = Get-PnPTenant
        $legacyPermission = [string]$tenant.DefaultLinkPermission

        $scopes = @(
            @{ Name = 'SharePoint sites'; Role = [string]$tenant.CoreDefaultShareLinkRole; ExistingAccess = $tenant.CoreDefaultLinkToExistingAccess }
            @{ Name = 'OneDrive';         Role = [string]$tenant.OneDriveDefaultShareLinkRole; ExistingAccess = $tenant.OneDriveDefaultLinkToExistingAccess }
        )

        $rows = [System.Collections.Generic.List[Object]]::new()

        ForEach ($s in $scopes) {
            If ($s.ExistingAccess -eq $true) { Continue }

            $role = $s.Role
            $fromLegacy = $false
            If ([string]::IsNullOrWhiteSpace($role) -or ($role -eq 'None') -or ($role -eq 'Uninitialized')) {
                $role = $legacyPermission
                $fromLegacy = $true
            }

            If ($role -ne 'Edit') { Continue }

            $rows.Add([PSCustomObject]@{
                    Name  = $s.Name
                    Prop  = [PSCustomObject]@{
                        'Default Link Permission' = $role
                        'Resolved From'           = If ($fromLegacy) { 'DefaultLinkPermission (legacy fallback)' } Else { 'Scoped setting' }
                        'Link To Existing Access' = [string]$s.ExistingAccess
                    }
                    State = ''
                })
        }

        If ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

return Inspect-SharePointDefaultLinkPermission
