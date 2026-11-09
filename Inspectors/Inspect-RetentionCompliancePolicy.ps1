$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-RetentionCompliancePolicy {
    Try {
        $retentionPolicies = Get-RetentionCompliancePolicy

        $policies = [System.Collections.Generic.List[Object]]::new()

        foreach ($policy in $retentionPolicies) {
            $rule = Get-RetentionCompliancerule | Where-Object { $_.Name -like ($policy.Name) } 

            $result = [PSCustomObject]@{
                Name               = $rule.Name
                Locations          = $rule.Workload
                Action             = $rule.RetentionComplianceAction
                'Retention Length' = "$($rule.RetentionDuration)"
            }

            $length = $result.'Retention Length' | Measure-Object -Character

            $retention = ''

            If (($result.'Retention Length' -eq 'Unlimited')) {
                $retention = "Indefinite Retention"
            }
            If (($length.Characters -ge 3) -and ($result.'Retention Length' -ne 'Unlimited') -and ([int]$result.'Retention Length' -ge 365)) {
                $retention = "$($result.'Retention Length'/365) Years"
            }
            If (($length.Characters -le 3) -and ($result.'Retention Length' -ne 'Unlimited') -and ([int]$result.'Retention Length' -lt 365)) {
                $retention = "$(($result.'Retention Length' % 365)/30) Months"
            }
            If (($length.Characters -le 3) -and ($result.'Retention Length' -ne 'Unlimited') -and ([int]$result.'Retention Length' -lt 365)) {
                $retention = "$(($result.'Retention Length' % 365) % 30) Days"
            }

            $resultAdd = [PSCustomObject]@{
                Name  = $result.Name
                Prop  = [PSCustomObject]@{
                    Locations          = $($result.Locations)
                    Action             = $($result.Action)
                    'Retention Period' = "$($retention) from Creation Date"
                }
                State = ''
            }

            $policies.Add($resultAdd)
        }

        If ($policies.Count -gt 0) {
            $finding.AffectedObjects = $policies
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

return Inspect-RetentionCompliancePolicy
