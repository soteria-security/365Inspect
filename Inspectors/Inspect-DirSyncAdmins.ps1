$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-DirSyncAdmins {
    Try {
        $dirsyncAdmins = [System.Collections.Generic.List[Object]]::new()

        $syncEnabled = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/organization").Value.onPremisesSyncEnabled

        If ($syncEnabled -eq $true) {
            $adminRoles = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryRoles").Value | Where-Object { $_.displayName -match "Administrator" }

            foreach ($role in $adminRoles) {
                $members = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/directoryRoles/$($role.id)/members").Value

                foreach ($user in $members) {
                    If ($user.onPremisesSyncEnabled -eq $true) {
                        $dirsyncAdmins.Add("$($user.displayName) - $($role.displayName)")
                    }
                }
            }
        }

        If ($dirsyncAdmins) {
            $finding.AffectedObjects = $dirsyncAdmins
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

Return Inspect-DirSyncAdmins
