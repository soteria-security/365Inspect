$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-ATPSafeLinks {
    Try {
        # This will throw an error if the environment under test does not have an ATP license, but should still work.
        $flag = $false

        $safe_links_policies = Get-SafeLinksPolicy

        $disabledPolicy = [System.Collections.Generic.List[Object]]::new()

        Foreach ($policy in $safe_links_policies) {
            If (($policy.EnableSafeLinksForEmail -eq $false) -and ($policy.EnableSafeLinksForTeams -eq $false) -and ($policy.EnableSafeLinksForOffice -eq $false) -and ($policy.EnableForInternalSenders -eq $false) -and ((Get-SafeLinksRule -Identity ($policy).Identity).State -eq "Enabled")) {
                $flag = $true

                $result = [PSCustomObject]@{
                    Name  = $policy.Identity
                    Prop  = [PSCustomObject]@{
                        SafeLinksRuleState       = (Get-SafeLinksRule -Identity ($policy).Identity).State
                        EnableSafeLinksForEmail  = $policy.EnableSafeLinksForEmail
                        EnableSafeLinksForTeams  = $policy.EnableSafeLinksForTeams
                        EnableSafeLinksForOffice = $policy.EnableSafeLinksForOffice
                        EnableForInternalSenders = $policy.EnableForInternalSenders
                    }
                    State = ''
                }

                $disabledPolicy.Add($result)
            }
        }

        If ($flag -eq $true) {
            $finding.AffectedObjects = $disabledPolicy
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

return Inspect-ATPSafeLinks
