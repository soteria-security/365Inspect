$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-CrossTenantServiceProviderOutbound {
    Try {
        $rows = [System.Collections.Generic.List[Object]]::new()

        # 1. Default cross-tenant policy.
        $errorMark = $Error.Count
        Try {
            $default = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/crossTenantAccessPolicy/default"
        }
        Catch {
            # Treat any read error as "feature unavailable / unconfigured"; continue to partner check.
            $default = $null
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        if ($null -ne $default) {
            # Invoke-GraphRequest returns a [Hashtable], whose PSObject.Properties are the
            # dictionary's own .NET members rather than the response fields, so the property-bag
            # lookup that used to sit here was always $null. That made the condition below always
            # true, so this finding fired on every tenant including correctly configured ones, and
            # the reported value always rendered 'Not Set'. Dot access returns $null only when the
            # field is genuinely absent, which preserves the absent / false / true distinction.
            $blockValue = $default.blockServiceProviderOutboundAccess
            if ($null -eq $blockValue -or $blockValue -ne $true) {
                $rows.Add([PSCustomObject]@{
                        Name  = 'Default Cross-Tenant Access Policy'
                        Prop  = [PSCustomObject]@{
                            'PolicyScope'                          = 'Default'
                            'blockServiceProviderOutboundAccess'   = if ($null -eq $blockValue) { 'Not Set' } else { [string]$blockValue }
                            'IsServiceProviderDefault'             = if ($null -ne $default.isServiceProvider) { [string]$default.isServiceProvider } else { 'N/A' }
                            'Recommendation'                       = 'Set blockServiceProviderOutboundAccess to true on the default policy unless service-provider-initiated outbound flows are explicitly required.'
                        }
                        State = ''
                    })
            }
        }

        # 2. Partner-specific policies.
        $partners = [System.Collections.Generic.List[Object]]::new()
        $errorMark2 = $Error.Count
        Try {
            $partnerQuery = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/crossTenantAccessPolicy/partners"
            if ($null -ne $partnerQuery.Value) { $partners.AddRange($partnerQuery.Value) }
            while ($null -ne $partnerQuery.'@odata.nextlink') {
                $partnerQuery = Invoke-GraphRequest -Method GET -Uri "$($partnerQuery.'@odata.nextlink')"
                if ($null -ne $partnerQuery.Value) { $partners.AddRange($partnerQuery.Value) }
            }
        }
        Catch {
            # Partner endpoint not available - only default-policy result will be returned.
            Write-Warning "Inspect-CrossTenantServiceProviderOutbound: Invoke-GraphRequest failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
        }

        foreach ($p in $partners) {
            $isServiceProvider = $p.isServiceProvider -eq $true
            # Same Hashtable hazard as the default policy above.
            $blockValue = $p.blockServiceProviderOutboundAccess
            $blocked = $p.blockServiceProviderOutboundAccess -eq $true

            # Only flag if the partner is designated a service provider AND the block is missing/false.
            # Non-service-provider partners are unaffected by this control.
            if (-not $isServiceProvider) { continue }
            if ($blocked) { continue }

            $rows.Add([PSCustomObject]@{
                    Name  = "Partner Tenant $($p.tenantId)"
                    Prop  = [PSCustomObject]@{
                        'PolicyScope'                        = 'Partner'
                        'TenantId'                           = $p.tenantId
                        'IsServiceProvider'                  = 'True'
                        'blockServiceProviderOutboundAccess' = if ($null -eq $blockValue) { 'Not Set' } else { [string]$blockValue }
                        'Recommendation'                     = 'Set blockServiceProviderOutboundAccess to true on this partner policy unless this service provider must initiate outbound flows from your tenant.'
                    }
                    State = ''
                })
        }

        If ($rows.Count -eq 0) { Return $null }

        # Count, not [string]::IsNullOrEmpty. Casting a collection to string joins each element's
        # ToString(), and PSCustomObject.ToString() is the empty string, so a collection holding
        # exactly one object-shaped entry converts to '' and IsNullOrEmpty reports true. This
        # inspector produces exactly one row whenever only the default policy is at fault, so the
        # finding was being discarded and the inspector scored as a clean pass.
        $finding.AffectedObjects = $rows
        Return $finding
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

Return Inspect-CrossTenantServiceProviderOutbound
