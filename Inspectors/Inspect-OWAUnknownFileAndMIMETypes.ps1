$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OWAUnknownFileAndMIMETypes {
    Try {
        $owaPolicies = Get-OwaMailboxPolicy

        $results = [System.Collections.Generic.List[Object]]::new()

        Foreach ($policy in $owaPolicies) {
            $unknownFileandMIMEtypes = ($policy).ActionForUnknownFileAndMIMETypes

            If ($unknownFileandMIMEtypes -ne 'Block') {
                $result = [PSCustomObject]@{
                    Name  = $policy.Name
                    Prop  = [PSCustomObject]@{
                        Action = $unknownFileandMIMEtypes
                    }
                    State = ''
                }

                $results.Add($result)
            }
        }

        If ($results.Count -gt 0) {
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

Return Inspect-OWAUnknownFileAndMIMETypes
