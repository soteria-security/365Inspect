$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-IPInUrlIsSpam {
    Try {
        $policies = Get-HostedContentFilterPolicy | Where-Object { $_.Name -notlike "*Preset Security Policy*" }

        $results = [System.Collections.Generic.List[Object]]::new()

        $settingOn = 0

        $totalCount = ($policies | Measure-Object).Count

        Foreach ($policy in $policies) {
            If ($policy.IncreaseScoreWithNumericIps -eq "On") {
                $settingOn ++
            }
            elseif ($policy.IncreaseScoreWithNumericIps -ne "On") {
                $result = [PSCustomObject]@{
                    Name  = $policy.Name
                    Prop  = [PSCustomObject]@{
                        IncreaseScoreWithNumericIps = $($policy.IncreaseScoreWithNumericIps)
                    }
                    State = ''
                }

                $results.Add($result)
            }
        }

        $finding.AffectedObjects = $results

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

return Inspect-IPInUrlIsSpam
