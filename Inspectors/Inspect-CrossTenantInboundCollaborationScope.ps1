$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-CrossTenantInboundCollaborationScope {
    Try {
        $rows = [System.Collections.Generic.List[Object]]::new()

        function Test-InboundSetting ($container, $settingName, $scopeLabel, $tenantId) {
            $setting = $null
            $errorMark = $Error.Count
            Try { $setting = $container.$settingName } Catch {}

            $accessType = $null
            Try { $accessType = $setting.accessType } Catch {}
            $applications = @()
            Try { $applications = @($setting.applications) } Catch {}
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }

            # Configuration considered tight when accessType is 'blocked' (no inbound)
            # or 'allowed' but scoped to a defined application list. 'allowed' with no
            # scoping or absent setting is the broad case we report.
            $isBroad = $false
            if ($null -eq $setting) { $isBroad = $true }
            elseif ($accessType -eq 'allowed' -and $applications.Count -eq 0) { $isBroad = $true }

            if ($isBroad) {
                $rows.Add([PSCustomObject]@{
                        Name  = if ($null -eq $tenantId) { "$scopeLabel - $settingName" } else { "Partner $tenantId - $settingName" }
                        Prop  = [PSCustomObject]@{
                            'PolicyScope'  = $scopeLabel
                            'TenantId'     = if ($null -eq $tenantId) { 'Default' } else { $tenantId }
                            'Setting'      = $settingName
                            'AccessType'   = if ([string]::IsNullOrEmpty($accessType)) { 'Not Set' } else { $accessType }
                            'AppCount'     = $applications.Count
                            'Recommendation' = if ($settingName -eq 'appServiceConnectSetting') {
                                'Restrict to specific applications via Graph PATCH appServiceConnectSetting.applications, or set accessType to blocked.'
                            } else {
                                'Define an explicit allow-list under m365CollaborationInboundSetting.applications, or set accessType to blocked.'
                            }
                        }
                        State = ''
                    })
            }
        }

        # 1. Default policy.
        $default = $null
        $errorMark = $Error.Count
        Try {
            $default = Invoke-GraphRequest -Method GET -Uri "https://$($global:graphURI)/beta/policies/crossTenantAccessPolicy/default"
        }
        Catch {
            Write-Warning "Inspect-CrossTenantInboundCollaborationScope: Invoke-GraphRequest failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        if ($null -ne $default) {
            Test-InboundSetting $default 'appServiceConnectSetting' 'Default' $null
            Test-InboundSetting $default 'm365CollaborationInboundSetting' 'Default' $null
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
            Write-Warning "Inspect-CrossTenantInboundCollaborationScope: Invoke-GraphRequest failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
        }

        foreach ($p in $partners) {
            Test-InboundSetting $p 'appServiceConnectSetting' 'Partner' $p.tenantId
            Test-InboundSetting $p 'm365CollaborationInboundSetting' 'Partner' $p.tenantId
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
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

Return Inspect-CrossTenantInboundCollaborationScope
