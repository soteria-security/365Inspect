$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-IntuneConfigRefresh {
    Try {
        $results = [System.Collections.ArrayList]::new()

        $policies = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/configurationPolicies?`$filter=platforms eq 'windows10'" -ErrorAction Stop).value

        ForEach ($policy in $policies) {
            $policySettings = (Invoke-GraphRequest -Method GET -Uri "https://$(@($global:graphURI))/beta/deviceManagement/configurationPolicies/$($policy.id)/settings" -ErrorAction Stop).value

            If ($policySettings.settingInstance.groupSettingCollectionValue.children.settingDefinitionId -eq 'device_vendor_msft_dmclient_provider_{providerid}_configrefresh_enabled') {
                $result = (($policySettings.settingInstance.groupSettingCollectionValue.children | Where-Object { $_.settingDefinitionId -eq 'device_vendor_msft_dmclient_provider_{providerid}_configrefresh_enabled' }).choiceSettingValue.value -split '{providerid}')[1]

                If ($result -eq '_configrefresh_enabled_false') {
                    $message = "$($policy.name): Config Refresh is disabled. Setting: $result"
                }
            }
            Else {
                Break
            }

            If ($message) {
                $results.Add($message) | Out-Null
            }
        }

        If (-NOT [string]::IsNullOrEmpty($results)) {
            $finding.AffectedObjects = $results
        }
        Else {
            $finding.AffectedObjects = "No Device Configuration Policies Enable Config Refresh"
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

Return Inspect-IntuneConfigRefresh