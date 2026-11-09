$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CAPolicies_platforms {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        $disabledPolicies = 0
        $reportOnlyPolicies = 0
        $incompletePolicies = 0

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
                Foreach ($policy in $conditionalAccess) {

                    $platforms = @("android", "iOS", "windows", "windowsPhone", "macOS", "linux")

                    If (($null -ne $policy.conditions.platforms) -and ((($policy.conditions.platforms.includePlatforms).Count -ge 1) -or (($policy.conditions.platforms.excludePlatforms).count -ge 1))) {
                        $result = [PSCustomObject]@{
                            Name  = $policy.displayName
                            Prop  = @{
                                State             = $policy.State
                                IncludedPlatforms = $policy.conditions.platforms.includeplatforms
                                ExcludedPlatforms = $policy.conditions.platforms.excludeplatforms
                                GrantConditions   = $policy.grantcontrols.builtincontrols
                                Finding           = ''
                            }
                            State = ''
                        }

                        If ((($result.Prop.IncludedPlatforms -ne 'all') -and ((($result.Prop.IncludedPlatforms).count + ($result.Prop.ExcludedPlatforms).count) -lt ($platforms).Count)) -and ($result.Prop.State -eq 'enabled')) {
                            foreach ($platform in $platforms) {
                                If ($result.Prop.IncludedPlatforms -notcontains $platform) {
                                    $result.Prop.Finding += "$platform devices not included in this policy. "
                                }
                                If ($result.Prop.ExcludedPlatforms -contains $platform) {
                                    $result.Prop.Finding += "$platform devices are explicitly excluded from this policy. "
                                }
                            }

                            $incompletePolicies += 1
                        }
                        ElseIf ((($result.Prop.IncludedPlatforms -eq 'all') -or ((($result.Prop.IncludedPlatforms).count + ($result.Prop.ExcludedPlatforms).count) -eq ($platforms).Count)) -and ($result.Prop.State -eq 'enabledForReportingButNotEnforced')) {
                            $reportOnlyPolicies += 1
                        }
                        ElseIf ((($result.Prop.IncludedPlatforms -eq 'all') -or ((($result.Prop.IncludedPlatforms).count + ($result.Prop.ExcludedPlatforms).count) -eq ($platforms).Count)) -and ($result.Prop.State -eq 'disabled')) {
                            $disabledPolicies += 1
                        }

                        $results.Add($result)
                    }
                }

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

return Inspect-CAPolicies_platforms
