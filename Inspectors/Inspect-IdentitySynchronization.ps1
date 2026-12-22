$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-IdentitySynchronization {
    Try {
        # Resolve a partner tenant GUID to "Display Name (default.onmicrosoft.com)". Requires the
        # CrossTenantInformation.ReadBasic.All permission; returns $null if unavailable so the caller
        # falls back to the tenant ID.
        Function Resolve-PartnerName($tenantId) {
            $errorMark = $Error.Count
            Try {
                $info = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/tenantRelationships/findTenantInformationByTenantId(tenantId='$($tenantId)')"
                If ($info.displayName -and $info.defaultDomainName) { Return "$($info.displayName) ($($info.defaultDomainName))" }
                ElseIf ($info.defaultDomainName) { Return $info.defaultDomainName }
                ElseIf ($info.displayName) { Return $info.displayName }
            }
            Catch {
                Write-Warning "Inspect-IdentitySynchronization: Invoke-GraphRequest failed - $($_.Exception.Message)"
                Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }
            Return $null
        }

        $partnersResp = Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/policies/crossTenantAccessPolicy/partners"
        $partners = @($partnersResp.value)

        Foreach ($partner in $partners) {
            $tenantId = $partner.tenantId
            $displayName = Resolve-PartnerName $tenantId
            If ([string]::IsNullOrEmpty($displayName)) { $displayName = $tenantId }

            # SOTERIA-VERIFIED 2026-10-21: the harness marks an inspector Errored when $Error grew
            # during its run and it returned no finding (365Inspect.ps1), and a CAUGHT error still
            # lands on $Error. Most partners have no sync policy, so the expected 404 below made
            # this inspector report as Errored on a healthy tenant, which excludes it from scoring
            # and tells the reader the control could not be evaluated. The mark is taken per
            # partner so only this iteration's handled record is trimmed; a genuine failure from an
            # earlier partner stays on $Error and still errors the inspector.
            $errorMark = $Error.Count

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
                # 404 = no sync policy configured for this partner (expected for most partners).
                # SOTERIA-VERIFIED 2026-11-21: Exception.Message reads "NotFound (Not Found)" with no
                # numeric code on this module build; the 404 and Directory_ObjectNotFound body sit in
                # ToString(), so the test reads both or the expected 404 is logged and left on $Error.
                If ("$($_.ToString()) $($_.Exception.Message)" -notmatch '\b404\b|NotFound') {
                    Write-Warning "IdentitySynchronization: error checking partner $tenantId - $($_.Exception.Message)"
                    Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
                }
                Else {
                    While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
                }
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

Return Inspect-IdentitySynchronization
