$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-PasswordExpiry {
    Try {
        $pass_expiry = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/v1.0/domains").Value

        $expPolicies = [System.Collections.Generic.List[Object]]::new()

        Foreach ($x in $pass_expiry) {
            If (-NOT ($x.PasswordValidityPeriodInDays -eq 2147483647)) {
                If ($null -ne $x.PasswordValidityPeriodInDays) {
                    $result = [PSCustomObject]@{
                        Name  = $x.Id
                        Prop  = [PSCustomObject]@{
                            PasswordValidityPeriodInDays = $x.PasswordValidityPeriodInDays
                        }
                        State = ''
                    }

                    $expPolicies.Add($result)
                }
            }
        }

        if ($null -ne $expPolicies) {
            $finding.AffectedObjects = $expPolicies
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

Return Inspect-PasswordExpiry
