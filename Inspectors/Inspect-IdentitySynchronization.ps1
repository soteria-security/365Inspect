$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-IdentitySynchronization {
    Try {
        # Resolve a partner tenant GUID to "Display Name (default.onmicrosoft.com)". Requires the
        # CrossTenantInformation.ReadBasic.All permission; returns $null if unavailable so the caller
        # falls back to the tenant ID.
        Function Resolve-PartnerName($tenantId) {
            Try {
                $info = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/tenantRelationships/findTenantInformationByTenantId(tenantId='$($tenantId)')"
                If ($info.displayName -and $info.defaultDomainName) { Return "$($info.displayName) ($($info.defaultDomainName))" }
                ElseIf ($info.defaultDomainName) { Return $info.defaultDomainName }
                ElseIf ($info.displayName) { Return $info.displayName }
            }
            Catch { }
            Return $null
        }

        $partnersResp = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/crossTenantAccessPolicy/partners"
        $partners = @($partnersResp.value)

        Foreach ($partner in $partners) {
            $tenantId = $partner.tenantId
            $displayName = Resolve-PartnerName $tenantId
            If ([string]::IsNullOrEmpty($displayName)) { $displayName = $tenantId }

            Try {
                $syncPolicy = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/crossTenantAccessPolicy/partners/$tenantId/identitySynchronization"

                If ($syncPolicy.userSyncInbound.isSyncAllowed -eq $true) {
                    $finding.AffectedObjects.Add(
                        [PSCustomObject]@{
                            Name  = $displayName
                            Prop  = [PSCustomObject]@{
                                'Tenant ID'   = $tenantId
                                'Sync Type'   = 'User Sync Inbound'
                                'Sync Status' = 'Enabled'
                            }
                            State = ''
                        }
                    ) | Out-Null
                }

                If ($syncPolicy.groupSyncInbound.isSyncAllowed -eq $true) {
                    $finding.AffectedObjects.Add(
                        [PSCustomObject]@{
                            Name  = $displayName
                            Prop  = [PSCustomObject]@{
                                'Tenant ID'   = $tenantId
                                'Sync Type'   = 'Group Sync Inbound'
                                'Sync Status' = 'Enabled'
                            }
                            State = ''
                        }
                    ) | Out-Null
                }
            }
            Catch {
                # 404 = no sync policy configured for this partner (expected for most partners)
                If ($_.Exception.Message -notmatch '404') { Write-Warning "IdentitySynchronization: error checking partner $tenantId - $($_.Exception.Message)" }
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

Return Inspect-IdentitySynchronization
