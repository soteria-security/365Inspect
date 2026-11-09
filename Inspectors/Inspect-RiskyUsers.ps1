$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-RiskyUsers {
    Try {
        $tenantLicense = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value

        If (($tenantLicense.ServicePlans.ServicePlanName -match "AAD_PREMIUM_P2")) {
            $riskyUsers = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/riskyUsers").Value
            $results = [System.Collections.Generic.List[Object]]::new()

            $riskState = @('atRisk', 'confirmedCompromised', 'unknownFutureValue')

            Foreach ($user in $riskyUsers) {
                $userDetails = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/riskyUsers/$($user.id)/history").Value

                Foreach ($history in $userDetails) {
                    $userHistory = [PSCustomObject]@{
                        Name          = $history.UserDisplayName
                        RiskState     = $history.riskState
                        RiskLevel     = $history.RiskLevel
                        RiskDetail    = $history.RiskDetail
                        RiskyActivity = $history.Activity.eventTypes
                        LastUpdated   = $history.RiskLastUpdatedDateTime
                    }

                    If ($userHistory.RiskState -in $riskState) {
                        $result = [PSCustomObject]@{
                            Name  = $($userHistory.Name)
                            Prop  = [PSCustomObject]@{
                                'Risk State'     = $($userHistory.RiskState)
                                'Risk Level'     = $($userHistory.RiskLevel)
                                'Risk Details'   = $($userHistory.RiskDetail)
                                'Risky Activity' = $($userHistory.RiskyActivity)
                                'Last Updated'   = $($userHistory.LastUpdated)
                            }
                            State = ''
                        }
                        $results.Add($result)
                    }
                }
            }

            If ($results) {
                $finding.AffectedObjects = $results
            }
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

return Inspect-RiskyUsers
