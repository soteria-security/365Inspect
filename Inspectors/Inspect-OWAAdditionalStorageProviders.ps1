$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OWAAdditionalStorageProviders {
    Try {
        $policies = Get-OWAMailboxPolicy

        $results = [System.Collections.Generic.List[Object]]::new()

        foreach ($policy in $policies) {
            if ($policy.AdditionalStorageProvidersAvailable -eq $true) {
                $result = [PSCustomObject]@{
                    Name  = $policy.Name
                    Prop  = [PSCustomObject]@{
                        AdditonalStorageProvidersAvaialble = ($policy.AdditionalStorageProvidersAvailable) -join ','
                    }
                    State = ''
                }

                $results.Add($result)
            }
        }

        if (($results | Measure-Object).count -gt 0) {
            $finding.AffectedObjects = $results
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

return Inspect-OWAAdditionalStorageProviders
