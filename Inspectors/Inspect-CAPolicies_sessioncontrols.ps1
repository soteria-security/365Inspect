$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CAPolicies_sessioncontrols {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        $disabledPolicies = 0
        $reportOnlyPolicies = 0
        $noAction = 0

        If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*") {
            $results = [System.Collections.Generic.List[Object]]::new()

            $secureDefault = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/identitySecurityDefaultsEnforcementPolicy").Value)

            $conditionalAccess = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/conditionalAccessPolicies").Value

            If ($secureDefault.IsEnabled -eq $true) {
                $secDef = [PSCustomObject]@{
                    Name = "Secure Defaults Enabled. Conditonal Access Not Supported."
                    Prop = [PSCustomObject]@{
                        'Secure Defaults Enabled' = $secureDefault.IsEnabled
                    }
                }

                $results.Add($secDef)
            }
            ElseIf (($secureDefault.IsEnabled -eq $false) -and (($conditionalAccess | Measure-Object).count -eq 0)) {
                $secDef = [PSCustomObject]@{
                    Name = "No Conditional Access Policies Exist"
                    Prop = [PSCustomObject]@{
                        'Secure Defaults Enabled'           = $secureDefault.IsEnabled
                        'Conditional Access Policies Count' = ($conditionalAccess | Measure-Object).count
                    }
                }

                $results.Add($secDef)
            }
            else {
                $totalCount = ($conditionalAccess | Measure-Object).Count

                Foreach ($policy in $conditionalAccess) {
                    $sessionControls = $policy.sessioncontrols

                    If (($null -eq $sessioncontrols)) {
                        $noAction += 1

                        $result = [PSCustomObject]@{
                            Name  = [string]$policy.displayName
                            Prop  = [PSCustomObject]@{
                                State           = $policy.State
                                SessionControls = 'None'
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                    Elseif (($sessioncontrols) -and ($policy.State -eq 'disabled')) {
                        $disabledPolicies += 1

                        $result = [PSCustomObject]@{
                            Name  = [string]$policy.displayName
                            Prop  = [PSCustomObject]@{
                                State           = $policy.State
                                SessionControls = $sessionControls.GetEnumerator() | Where-Object { $null -ne $_.Value }
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                    Elseif (($sessioncontrols) -and ($policy.State -eq 'enabledForReportingButNotEnforced')) {
                        $reportOnlyPolicies += 1

                        $result = [PSCustomObject]@{
                            Name  = [string]$policy.displayName
                            Prop  = [PSCustomObject]@{
                                State           = $policy.State
                                SessionControls = $sessionControls.GetEnumerator() | Where-Object { $null -ne $_.Value }
                            }
                            State = ''
                        }

                        $results.Add($result)
                    }
                }

            }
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

return Inspect-CAPolicies_sessioncontrols
