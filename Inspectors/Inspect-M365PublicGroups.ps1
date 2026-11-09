$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-M365PublicGroups {
    Try {
        $m365Groups = Get-UnifiedGroup | Where-Object { $_.AccessType -eq 'Public' }

        $publicGroups = [System.Collections.Generic.List[Object]]::new()

        foreach ($group in $m365Groups) {
            $result = [PSCustomObject]@{
                Name  = $group.DisplayName
                Prop  = [PSCustomObject]@{
                    AccessType = $group.AccessType
                }
                State = ''
            }

            $publicGroups.Add($result)
        }

        If (($publicGroups | Measure-Object).Count -gt 0) {
            $finding.AffectedObjects = $publicGroups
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

return Inspect-M365PublicGroups
