$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-AzureRMS {
    Try {
        $subscribedSkus = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value | Where-Object { $_.servicePlans.servicePlanName -match "\bRMS_S_.*\b" }
        
        $status = (Get-IRMConfiguration).AzureRMSLicensingEnabled

        If ($subscribedSkus) {
            If ($status -eq $false) {
                $result = [PSCustomObject]@{
                    Name = $subscribedSkus.skuPartNumber
                    Prop = @{
                        Enabled = (Get-IRMConfiguration).AzureRMSLicensingEnabled
                    }
                }

                $finding.AffectedObjects = $result
            }
        }
        ElseIf ($status -eq $false) {
            $finding.AffectedObjects = "AzureRMS is not licensed"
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

return Inspect-AzureRMS
