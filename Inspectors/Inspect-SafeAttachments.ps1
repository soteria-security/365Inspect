$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-SafeAttachments {
    Try {
        Try {
            $results = [System.Collections.Generic.List[Object]]::new()

            $safe_attachment_policies = Get-SafeAttachmentPolicy

            ForEach ($policy in $safe_attachment_policies) {
                If ((-not $policy.IsBuiltInProtection) -and ($policy.Enable -ne $true)) {
                    $result = [PSCustomObject]@{
                        Name  = $policy.Identity
                        Prop  = [PSCustomObject]@{
                            Enabled           = $policy.Enable
                            Action            = $policy.Action
                            BuiltInProtection = $policy.IsBuiltInProtection
                        }
                        State = ''
                    }

                    $results.Add($result)
                }
            }

            $finding.AffectedObjects = $results
        }
        Catch {
            return $null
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

return Inspect-SafeAttachments
