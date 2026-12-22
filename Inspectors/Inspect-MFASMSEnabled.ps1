$ErrorActionPreference = "Stop"

# Import error log function
$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Resolve-TelephonyProviderState {
    # SOTERIA-VERIFIED 2026-11-02: telecomProviderSettings is documented on Graph v1.0 and beta as a
    # property of smsAuthenticationMethodConfiguration and voiceAuthenticationMethodConfiguration,
    # carrying url, appId, isEvaluationModeEnabled, and migrationPercentage. The page was updated
    # 2026-10-31. It is NOT present in either the v1.0 or the beta CSDL as refreshed on 2026-11-02,
    # so documentation and published metadata disagree about this surface.
    # https://learn.microsoft.com/en-us/graph/api/resources/telecomprovidersettings?view=graph-rest-1.0
    #
    # The consequence is the whole design of this read: an absent value cannot be distinguished from
    # an unreadable one, Microsoft documents no value for an unconfigured tenant, and so an absent
    # value resolves to Unknown and never to a failure or to a pass. Do not "simplify" the null
    # branch into "no provider configured".
    Param($Configuration)

    $settings = $Configuration.telecomProviderSettings

    If ($null -eq $settings) {
        Return [PSCustomObject]@{
            Status              = 'Unknown'
            Url                 = ''
            AppId               = ''
            EvaluationMode      = ''
            MigrationPercentage = ''
            Detail              = 'No telecom provider settings were returned for this method. Microsoft does not document what an unconfigured tenant returns, and the property is absent from the published Graph metadata, so this cannot be read as "no provider configured". Confirm the provider state in the Microsoft Entra admin center before relying on it.'
        }
    }

    $evaluationMode = ($settings.isEvaluationModeEnabled -eq $true)
    $percentage = $settings.migrationPercentage
    $parsed = 0
    $fullyRouted = ([int]::TryParse("$percentage", [ref]$parsed) -and $parsed -eq 100)

    $status = if ($evaluationMode -or -not $fullyRouted) { 'InProgress' } else { 'Configured' }

    Return [PSCustomObject]@{
        Status              = $status
        Url                 = "$($settings.url)"
        AppId               = "$($settings.appId)"
        EvaluationMode      = if ($evaluationMode) { 'True' } else { 'False' }
        MigrationPercentage = if ($null -ne $percentage) { "$percentage" } else { 'Not returned' }
        Detail              = if ($status -eq 'InProgress') {
            'A telecom provider is configured but is not carrying all authentication traffic. In evaluation mode, or at a routing percentage below 100, Microsoft still delivers the remainder, so the tenant is not yet insulated from the retirement.'
        }
        Else {
            'A telecom provider is configured and is set to carry all authentication traffic. This reports routing intent only. Provider health, delivery success, and credential expiry are not readable from the authentication methods policy.'
        }
    }
}

Function Inspect-MFASMSEnabled {
    Try {
        $authMethods = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/authenticationMethodsPolicy").AuthenticationMethodConfigurations | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.smsAuthenticationMethodConfiguration' }

        If ($authMethods.State -eq "enabled") {
            $provider = Resolve-TelephonyProviderState -Configuration $authMethods

            $rows = [System.Collections.Generic.List[Object]]::new()
            $rows.Add([PSCustomObject]@{
                    Name  = 'SMS MFA method enabled on the tenant'
                    Prop  = [PSCustomObject]@{
                        'Method'                 = 'SMS'
                        'State'                  = 'Enabled'
                        'Telephony Provider'     = $provider.Status
                        'Evaluation Mode'        = $provider.EvaluationMode
                        'Migration Percentage'   = $provider.MigrationPercentage
                        'Provider Endpoint'      = $provider.Url
                        'Provider Application'   = $provider.AppId
                        'Cloud'                  = "$(@($global:TenantType))"
                        'Retirement'             = 'Microsoft-provided SMS and voice retire 2027-02-01 for all users except Global Administrators and external users, who follow on 2027-07-01. Internal guest users remain on the February date. The timeline applies to public cloud environments only.'
                        'Detail'                 = $provider.Detail
                    }
                    State = ''
                }) | Out-Null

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

Return Inspect-MFASMSEnabled
