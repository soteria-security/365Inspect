$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-ExternalContactSharing {
    Try {
        $policies = Get-SharingPolicy
        $flagged = [System.Collections.Generic.List[Object]]::new()

        ForEach ($policy in $policies) {
            # A sharing-policy domain entry that targets all domains ("*") AND includes a
            # Contacts sharing action means contacts are shared with every external domain.
            $sharesContactsWithAll = $false
            ForEach ($entry in $policy.Domains) {
                $e = [string]$entry
                If ($e.Contains('*') -and $e.Contains('Contacts')) {
                    $sharesContactsWithAll = $true
                }
            }

            If ($sharesContactsWithAll) {
                $result = [PSCustomObject]@{
                    Name = $policy.Name
                    Prop = [PSCustomObject]@{
                        Enabled = $policy.Enabled
                        Default = $policy.Default
                        Domains = $policy.Domains -join ', '
                    }
                }
                $flagged.Add($result)
            }
        }

        If (($flagged | Measure-Object).Count -ne 0) {
            $finding.AffectedObjects = $flagged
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

return Inspect-ExternalContactSharing
