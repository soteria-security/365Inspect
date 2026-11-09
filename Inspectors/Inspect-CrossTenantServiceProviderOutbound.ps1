$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CrossTenantServiceProviderOutbound {
    Try {
        $rows = [System.Collections.Generic.List[Object]]::new()

        # 1. Default cross-tenant policy.
        Try {
            $default = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/crossTenantAccessPolicy/default"
        }
        Catch {
            # Treat any read error as "feature unavailable / unconfigured"; continue to partner check.
            $default = $null
        }

        if ($null -ne $default) {
            $blockValue = $default.PSObject.Properties['blockServiceProviderOutboundAccess']
            if ($null -eq $blockValue -or $default.blockServiceProviderOutboundAccess -ne $true) {
                $rows.Add([PSCustomObject]@{
                        Name  = 'Default Cross-Tenant Access Policy'
                        Prop  = [PSCustomObject]@{
                            'PolicyScope'                          = 'Default'
                            'blockServiceProviderOutboundAccess'   = if ($null -eq $blockValue) { 'Not Set' } else { [string]$default.blockServiceProviderOutboundAccess }
                            'IsServiceProviderDefault'             = if ($null -ne $default.isServiceProvider) { [string]$default.isServiceProvider } else { 'N/A' }
                            'Recommendation'                       = 'Set blockServiceProviderOutboundAccess to true on the default policy unless service-provider-initiated outbound flows are explicitly required.'
                        }
                        State = ''
                    })
            }
        }

        # 2. Partner-specific policies.
        $partners = [System.Collections.Generic.List[Object]]::new()
        Try {
            $partnerQuery = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/crossTenantAccessPolicy/partners"
            if ($null -ne $partnerQuery.Value) { $partners.AddRange($partnerQuery.Value) }
            while ($null -ne $partnerQuery.'@odata.nextlink') {
                $partnerQuery = Invoke-GraphRequest -Method GET -Uri "$($partnerQuery.'@odata.nextlink')"
                if ($null -ne $partnerQuery.Value) { $partners.AddRange($partnerQuery.Value) }
            }
        }
        Catch {
            # Partner endpoint not available — only default-policy result will be returned.
        }

        foreach ($p in $partners) {
            $isServiceProvider = $p.isServiceProvider -eq $true
            $blockValue = $p.PSObject.Properties['blockServiceProviderOutboundAccess']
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
                        'blockServiceProviderOutboundAccess' = if ($null -eq $blockValue) { 'Not Set' } else { [string]$p.blockServiceProviderOutboundAccess }
                        'Recommendation'                     = 'Set blockServiceProviderOutboundAccess to true on this partner policy unless this service provider must initiate outbound flows from your tenant.'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-CrossTenantServiceProviderOutbound
