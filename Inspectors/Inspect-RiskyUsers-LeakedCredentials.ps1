$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-RiskyUsers-LeakedCredentials {
    Try {
        $safeStates = @("remediated", "dismissed", "confirmedSafe")

        $leaked = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identityProtection/riskDetections?`$filter=riskEventType eq 'leakedCredentials'").value | Where-Object { $_.riskState -notin $safeStates }

        $results = [System.Collections.ArrayList]::new()
        
        ForEach ($item in $leaked) {
            $results.Add([PSCustomObject]@{
                    userPrincipalName   = $item.userPrincipalName
                    userDisplayName     = $item.userDisplayName
                    riskType            = $item.riskType
                    riskEventType       = $item.riskEventType
                    source              = $item.source
                    riskState           = $item.riskState
                    riskDetail          = $item.riskDetail
                    detectionTimingType = $item.detectionTimingType
                    detectedDateTime    = $item.detectedDateTime
                })
        }
        
        $finding.AffectedObjects = $results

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

return Inspect-RiskyUsers-LeakedCredentials
