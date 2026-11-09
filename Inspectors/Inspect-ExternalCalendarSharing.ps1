$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-ExternalCalendarSharing {
    Try {
        $enabled_share_policies = Get-SharingPolicy | Where-Object -FilterScript { $_.Enabled }
        $enabled_external_share_policies = [System.Collections.Generic.List[Object]]::new()

        ForEach ($policy in $enabled_share_policies) {
            $domains = $policy | Select-Object -ExpandProperty Domains
            $calendar_sharing_anon = ($domains -like 'Anonymous:Calendar*')
            If ($policy.Domains -contains $calendar_sharing_anon) {
                $result = [PSCustomObject]@{
                    Name = $policy.Name
                    Prop = [PSCustomObject]@{
                        Enabled = $policy.Enabled
                        Domains = $policy.Domains -join ','
                    }
                }

                $enabled_external_share_policies.Add($result)
            }
        }

        If (($enabled_external_share_policies | Measure-Object).Count -NE 0) {
            $finding.AffectedObjects = $enabled_external_share_policies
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

return Inspect-ExternalCalendarSharing
