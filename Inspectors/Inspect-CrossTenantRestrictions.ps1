$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CrossTenantRestrictions {
    Try {
        $tenantLicense = ((Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/subscribedSkus").Value).ServicePlans

        $results = [System.Collections.Generic.List[Object]]::new()

        If ($tenantLicense.ServicePlanName -match "AAD_PREMIUM*") {
            $crossTenantPolicies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/crossTenantAccessPolicy")

            ForEach ($policy in $crossTenantPolicies) {
                $definition = ($policy.definition | ConvertFrom-Json -Depth 10).crossTenantAccessPolicy

                $result = [PSCustomObject]@{
                    Name  = $policy.displayName
                    Prop  = [PSCustomObject]@{
                        Version         = $definition.Version
                        MigrationStatus = $definition.MigrationStatus
                        LastModified    = $definition.LastModified
                        TenantGroup     = [PSCustomObject]@{
                            Tenants       = $definition.TenantGroup.Tenants
                            FromMyTenancy = [PSCustomObject]@{
                                AllowB2B                     = $definition.TenantGroup.FromMyTenancy.AllowB2B | Where-Object { $null -ne $_ }
                                AllowNativeFederation        = $definition.TenantGroup.FromMyTenancy.AllowNativeFederation | Where-Object { $null -ne $_ }
                                AutoUserConsent              = $definition.TenantGroup.FromMyTenancy.AutoUserConsent | Where-Object { $null -ne $_ }
                                AutoRedeemUserInvite         = $definition.TenantGroup.FromMyTenancy.AutoRedeemUserInvite | Where-Object { $null -ne $_ }
                                AllowCrossCloudTeamsMeetings = $definition.TenantGroup.FromMyTenancy.AllowCrossCloudTeamsMeetings | Where-Object { $null -ne $_ }
                                AllowProtectedContentSharing = $definition.TenantGroup.FromMyTenancy.AllowProtectedContentSharing | Where-Object { $null -ne $_ }
                            }
                            ToMyTenancy   = [PSCustomObject]@{
                                AllowB2B                     = $definition.TenantGroup.ToMyTenancy.AllowB2B | Where-Object { $null -ne $_ }
                                AllowNativeFederation        = $definition.TenantGroup.ToMyTenancy.AllowNativeFederation | Where-Object { $null -ne $_ }
                                AutoUserConsent              = $definition.TenantGroup.ToMyTenancy.AutoUserConsent | Where-Object { $null -ne $_ }
                                AutoRedeemUserInvite         = $definition.TenantGroup.ToMyTenancy.AutoRedeemUserInvite | Where-Object { $null -ne $_ }
                                AllowCrossCloudTeamsMeetings = $definition.TenantGroup.ToMyTenancy.AllowCrossCloudTeamsMeetings | Where-Object { $null -ne $_ }
                                AllowProtectedContentSharing = $definition.TenantGroup.ToMyTenancy.AllowProtectedContentSharing | Where-Object { $null -ne $_ }
                            }
                        }
                    }
                    State = ''
                }

                $results.Add($result)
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

Return Inspect-CrossTenantRestrictions