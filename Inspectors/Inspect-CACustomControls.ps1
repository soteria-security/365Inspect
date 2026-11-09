$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-CACustomControls {
    Try {
        $uri = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?`$select=id,displayName,state,grantControls"
        $policies = [System.Collections.Generic.List[Object]]::new()
        Try {
            $resp = Invoke-MgGraphRequest -Uri $uri -Method GET -ErrorAction Stop
            if ($resp.value) { $policies.AddRange($resp.value) }
            $nextLink = $resp.'@odata.nextLink'
            while ($nextLink) {
                $resp = Invoke-MgGraphRequest -Uri $nextLink -Method GET -ErrorAction Stop
                if ($resp.value) { $policies.AddRange($resp.value) }
                $nextLink = $resp.'@odata.nextLink'
            }
        } Catch { Return $null }

        if ($policies.Count -eq 0) { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        $activeCount = 0
        foreach ($policy in $policies) {
            $customControls = @($policy.grantControls.customAuthenticationFactors | Where-Object { $_ })
            if ($customControls.Count -eq 0) { continue }

            if ($policy.state -ne 'disabled') { $activeCount++ }

            $builtIn = @($policy.grantControls.builtInControls | Where-Object { $_ })
            $rows.Add([PSCustomObject]@{
                    Name  = $policy.displayName
                    Prop  = [PSCustomObject]@{
                        'PolicyState'         = $policy.state
                        'CustomControls'      = ($customControls -join ', ')
                        'GrantOperator'       = $policy.grantControls.operator
                        'OtherGrantControls'  = if ($builtIn.Count -gt 0) { $builtIn -join ', ' } else { 'None' }
                        'CreateModifyBlocked' = 'September 2026'
                        'Retirement'          = 'May 2027'
                        'Action'              = 'Migrate to an external authentication method with the standard Require multifactor authentication grant control'
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
            $discriminator = if ($activeCount -gt 0) { 'CustomControlsEnabledPolicies' } else { 'CustomControlsDisabledPoliciesOnly' }
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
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

Return Inspect-CACustomControls
