$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$path = @($global:deliverables_path)

Function Inspect-EXOPowerShell {
    Try {

        if ((Test-path (Join-Path $path 'Exchange')) -eq $true) {
            $path = (Join-Path $path 'Exchange')
        }
        Else {
            $path = New-Item -ItemType Directory -Force -Path (Join-Path $path 'Exchange')
        }

        # Client Access Rules were retired by Microsoft in September 2024 and no longer gate
        # this check; enumerate Remote PowerShell-enabled users unconditionally.
        $Users = Get-User -ResultSize Unlimited -Filter { RemotePowerShellEnabled -eq $true }

        If (($Users | Measure-Object).count -gt 0) {
            $Users | Export-Csv -Path (Join-Path $path 'ExchangePowerShellEnabledUsers.csv') -NoTypeInformation
            $results = [System.Collections.Generic.List[Object]]::new()

            ForEach ($user in $users) {
                $result = [PSCustomObject]@{
                    Name  = $user.DisplayName
                    Prop  = [PSCustomObject]@{
                        Name    = $user.Name
                        Enabled = $user.AccountDisabled
                    }
                    State = ''
                }

                $results.Add($result)
            }

            $finding.AffectedObjects = $results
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

Return Inspect-EXOPowerShell
