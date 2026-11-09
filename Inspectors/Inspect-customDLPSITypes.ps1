$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-customDLPSITypes {
    Try {
        $dlpCmdlet = Get-Command "Get-DlpSensitiveInformationType" -ErrorAction SilentlyContinue

        If ($null -eq $dlpCmdlet) {
            Write-Warning "DLP Cmdlets are not available in this tenant or session."
            Return $null
        }
        Else {
            $dlpPolicies = Get-DlpSensitiveInformationType | Where-Object { $_.publisher -notlike "Microsoft Corporation" }

            If ($dlpPolicies.count -lt 1) {
                $finding.AffectedObjects = "No custom DLP sensitive information types defined."
            }

            If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) {
                Return $finding
            }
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
return Inspect-customDLPSITypes
