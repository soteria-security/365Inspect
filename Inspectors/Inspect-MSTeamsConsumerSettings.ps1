$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-MSTeamsConsumerSettings {
    Try {
        $configuration = Get-CsTenantFederationConfiguration

        $result = $null

        If (($configuration.AllowTeamsConsumerInbound -eq $true) -and ($configuration.AllowTeamsConsumer -eq $true)) {
            $result = "Public Teams users can initiate unsolicited communication to internal recipients"
        }
        ElseIf (($configuration.AllowTeamsConsumer -eq $true) -and ($configuration.AllowTeamsConsumerInbound -eq $false)) {
            $result = "Users are allowed to initiate communication with public Teams users"
        }

        If ([string]::IsNullOrEmpty($result)) {
            Return $null
        }

        $finding.AffectedObjects = $result

        Return $finding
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
        Return $null
    }
}

return Inspect-MSTeamsConsumerSettings
