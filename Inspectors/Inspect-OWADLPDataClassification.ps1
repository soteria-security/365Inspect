$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OWADLPDataClassification {
    Try {
        $policies = $null
        Try {
            $policies = @(Get-DlpCompliancePolicy -ErrorAction Stop | Where-Object {
                $_.Mode -eq 'Enable' -and ($_.ExchangeLocation -or $_.Workload -match 'Exchange')
            })
        } Catch { Return $null }

        if ($policies.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($policy in $policies) {
            Try {
                $rules = Get-DlpComplianceRule -Policy $policy.Name -ErrorAction Stop
                foreach ($rule in $rules) {
                    if ($rule.Disabled -eq $true) { continue }
                    if (-not $rule.ContentContainsSensitiveInformation -and -not $rule.HasSensitiveInformation) { continue }

                    $hasLabelCondition = -not [string]::IsNullOrEmpty($rule.ContentContainsSensitivityLabel) -or
                                        -not [string]::IsNullOrEmpty($rule.ExceptIfContentContainsSensitivityLabel)
                    $hasLabelAction = -not [string]::IsNullOrEmpty($rule.ApplyHtmlDisclaimer) -eq $false -and
                                     ($rule.PSObject.Properties['SetLabel'] -and -not [string]::IsNullOrEmpty($rule.SetLabel)) -or
                                     ($rule.PSObject.Properties['ApplySensitivityLabel'] -and -not [string]::IsNullOrEmpty($rule.ApplySensitivityLabel))

                    if ($hasLabelCondition -or $hasLabelAction) { continue }

                    $sitCount = if ($rule.ContentContainsSensitiveInformation) { @($rule.ContentContainsSensitiveInformation).Count } else { 0 }
                    $rows.Add([PSCustomObject]@{
                        Name  = "$($policy.Name) / $($rule.Name)"
                        Prop  = [PSCustomObject]@{
                            'PolicyName'                = $policy.Name
                            'RuleName'                  = $rule.Name
                            'SensitiveInfoTypeCount'    = [string]$sitCount
                            'HasSensitivityLabelCond'   = 'No'
                            'HasLabelEnforcementAction' = 'No'
                            'Action'                    = 'Add sensitivity label condition or apply-label action to close the classification gap'
                        }
                        State = ''
                    })
                }
            } Catch { Continue }
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

Return Inspect-OWADLPDataClassification
