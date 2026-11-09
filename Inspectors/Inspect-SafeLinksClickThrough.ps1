$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SafeLinksClickThrough {
    $policies = [System.Collections.Generic.List[Object]]::new()

    Try {

        Try {
            $click_through_policies = Get-SafeLinksPolicy
            $flag = $false

            If ($click_through_policies.AllowClickThrough -eq $false) {

            }
            Else {
                $flag = $true
            }
        }
        Catch [System.Management.Automation.CommandNotFoundException] {

        }

        If ($flag -eq $true) {
            foreach ($policy in $click_through_policies) {
                $result = [PSCustomObject]@{
                    Name  = $policy.name
                    Prop  = [PSCustomObject]@{
                        AllowClickThrough = $policy.AllowClickThrough
                    }
                    State = ''
                }

                $policies.Add($result)
            }
        }

        $finding.AffectedObjects = $policies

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

return Inspect-SafeLinksClickThrough
