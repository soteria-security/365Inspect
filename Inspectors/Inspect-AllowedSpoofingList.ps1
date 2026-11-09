$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-AllowedSpoofingList {
    Try {
        $Objects = Get-TenantAllowBlockListSpoofItems | Where-Object { $_.Action -eq "Allow" }
        $sendingInfrastructure = [System.Collections.Generic.List[Object]]::new()

        If ($Objects.Count -ne 0) {
            ForEach ($Object in $Objects) {
                $entry = [PSCustomObject]@{
                    Name = $Object.Identity
                    Prop = @{
                        SendingInfrastructure = $Object.SendingInfrastructure
                        SpoofedUser           = $Object.SpoofedUser
                        SpoofType             = $Object.SpoofType
                        Action                = $Object.Action
                    }
                }
                $sendingInfrastructure.Add($entry)
            }
            $finding.AffectedObjects = $sendingInfrastructure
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

return Inspect-AllowedSpoofingList
