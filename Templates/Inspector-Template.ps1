$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

$path = @($out_path)

Function Inspect-TemplateName {
    Try {
        $results = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/<resource>"

        ForEach ($item in $results.value) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name = $item.displayName
                    Prop = [PSCustomObject]@{
                        'Setting' = $item.setting
                        'Scope'   = $item.scope
                    }
                })
        }

        If (@($finding.AffectedObjects).Count -gt 0) {
            Return $finding
        }

        Return $null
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

Return Inspect-TemplateName
