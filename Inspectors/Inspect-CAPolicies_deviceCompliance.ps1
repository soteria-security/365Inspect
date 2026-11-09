$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CAPolicies_deviceCompliance {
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
                $policies = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/identity/conditionalAccess/policies").Value)

                $totalCount = ($policies | Measure-Object).Count

                If (($policies | Measure-Object).Count -gt 0) {
                    $results = [System.Collections.Generic.List[Object]]::new()

                    Foreach ($policy in $policies) {

                        $result = [PSCustomObject]@{
                            Name  = $policy.DisplayName
                            Prop  = [PSCustomObject]@{
                                State               = $policy.State
                                GrantConditions     = $policy.grantcontrols.builtincontrols
                                DeviceConfiguration = $policy.conditions.devices
                            }
                            State = ''
                        }

                        # Enabled Policies
                        If ((($result.GrantConditions -ne 'Block') -and ($result.DeviceConfiguration.deviceFilter.rule -ne 'device.isCompliant -eq True') -and ($result.DeviceConfiguration.deviceFilter.mode -ne 'exclude')) -or ($result.GrantConditions -notcontains 'compliantDevice')) {
                            $noAction += 1
                        }

                        # Disabled Policies
                        If ((($result.GrantConditions -eq 'Block') -and ($result.DeviceConfiguration.deviceFilter.rule -eq 'device.isCompliant -eq True') -and ($result.DeviceConfiguration.deviceFilter.mode -eq 'exclude')) -or ($result.GrantConditions -contains 'compliantDevice') -and $result.State -eq 'disabled') {
                            $results.Add($result)
                            $disabledPolicies += 1
                        }

                        # Report Only Policies
                        If ((($result.GrantConditions -eq 'Block') -and ($result.DeviceConfiguration.deviceFilter.rule -eq 'device.isCompliant -eq True') -and ($result.DeviceConfiguration.deviceFilter.mode -eq 'exclude')) -or ($result.GrantConditions -contains 'compliantDevice') -and $result.State -eq 'enabledForReportingButNotEnforced') {
                            $results.Add($result)
                            $reportOnlyPolicies += 1
                        }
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

return Inspect-CAPolicies_deviceCompliance
