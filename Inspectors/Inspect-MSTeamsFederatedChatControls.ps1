$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

Function Inspect-MSTeamsFederatedChatControls {
    Try {
        $fedConfig = Get-CsTenantFederationConfiguration -ErrorAction Stop

        # The controls only matter where federation is on; a tenant with federation
        # fully disabled has no federated group chat exposure.
        if ($fedConfig.AllowFederatedUsers -eq $false) { Return $null }

        # Restrictive posture: an explicit domain allow-list, or any External Access
        # Policy that turns federation off for a subset of users.
        $usesAllowList = ("$($fedConfig.AllowedDomains)" -match 'Domain=')
        $restrictedPolicies = @()
        $errorMark = $Error.Count
        Try {
            $restrictedPolicies = @(Get-CsExternalAccessPolicy -ErrorAction Stop | Where-Object { $_.EnableFederationAccess -eq $false })
        } Catch {
            Write-Warning "Inspect-MSTeamsFederatedChatControls: Get-CsExternalAccessPolicy failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
        }

        if (-not $usesAllowList -and $restrictedPolicies.Count -eq 0) { Return $null }

        # MC1423114: the parameters exist in the module ahead of release but have no
        # effect before their availability dates, so values read earlier are not
        # authoritative.
        $controls = @(
            [PSCustomObject]@{ Name = 'EnableExternalAccessRestrictionsForChatParticipants'; AvailableFrom = [datetime]'2026-07-31' }
            [PSCustomObject]@{ Name = 'EnableMutualFederationForChatParticipants'; AvailableFrom = [datetime]'2026-09-30' }
        )

        $configProps = $fedConfig.PSObject.Properties.Name
        $rows = [System.Collections.Generic.List[Object]]::new()
        $disabledCount = 0

        foreach ($control in $controls) {
            $exists = $configProps -contains $control.Name
            $released = (Get-Date) -ge $control.AvailableFrom
            $value = if ($exists) { $fedConfig.$($control.Name) } else { $null }

            if ($exists -and $released -and $value -eq $true) { continue }

            $status = if (-not $released -or -not $exists) {
                "Pending availability ($($control.AvailableFrom.ToString('yyyy-MM-dd')))"
            }
            else {
                $disabledCount++
                'Available but disabled'
            }

            $rows.Add([PSCustomObject]@{
                    Name  = $control.Name
                    Prop  = [PSCustomObject]@{
                        'Status'                          = $status
                        'CurrentValue'                    = if ($null -ne $value) { "$value" } else { '(not present)' }
                        'AvailableFrom'                   = $control.AvailableFrom.ToString('yyyy-MM-dd')
                        'UsesDomainAllowList'             = $usesAllowList
                        'RestrictedExternalAccessPolicies' = $restrictedPolicies.Count
                    }
                    State = ''
                })
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
            $discriminator = if ($disabledCount -gt 0) { 'EnforcementControlsDisabled' } else { 'ControlsPendingAvailability' }
            If ($discriminator -in @('ControlsPendingAvailability')) { Return $null }
        }

        If (@($finding.AffectedObjects).Count -gt 0) { Return $finding }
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

Return Inspect-MSTeamsFederatedChatControls
