$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseGate = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseGate.ps1')

. $licenseGate

Function Inspect-RiskyUsers {
    Try {
        # SOTERIA-VERIFIED 2026-10-20: gates on the requirement this inspector's own finding definitions
        # declare, resolved through the shared rule table rather than a token comparison kept here. One
        # vocabulary, one place to correct a rule, and the catalog is read once per run.
        $licensed = Test-LicenseRequirement -Requirement 'Microsoft Entra ID P2' -Catalog @(Get-TenantLicenseCatalogCached)

        If (-not $licensed) {
            $finding.AffectedObjects.Add([PSCustomObject]@{
                    Name  = 'Licensing - Microsoft Identity Protection: Risky Users Found'
                    Prop  = [PSCustomObject]@{
                        'Status'          = 'Unlicensed'
                        'RequiredLicense' = 'Microsoft Entra ID P2'
                        'Recommendation'  = 'Acquire Microsoft Entra ID P2 to enable this capability.'
                    }
                    State = ''
                })
            Add-LicenseGateEvidence -Finding $finding -Requirement 'Microsoft Entra ID P2'
            Return $finding
        }

        If ($licensed) {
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

        If (@($finding.AffectedObjects).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

return Inspect-RiskyUsers
