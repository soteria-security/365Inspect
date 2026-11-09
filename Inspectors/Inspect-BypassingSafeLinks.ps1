$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-BypassingSafeLinks {
    Try {
        $results = [System.Collections.Generic.List[Object]]::new()

        $safe_links_bypass_rules = @(Get-TransportRule | Where-Object { ($_.State -eq "Enabled") -and ($_.SetHeaderName -eq "X-MS-Exchange-Organization-SkipSafeLinksProcessing") })

        If ($safe_links_bypass_rules.Count -ne 0) {
            Foreach ($rule in $safe_links_bypass_rules) {
                $result = [PSCustomObject]@{
                    Name  = $rule.Name
                    Prop  = [PSCustomObject]@{
                        State       = $rule.State
                        Description = $rule.Description
                    }
                    State = ''
                }
                $results.Add($result)
            }
        }

        $finding.AffectedObjects = $results

        If ($results.Count -gt 0) {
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

return Inspect-BypassingSafeLinks
