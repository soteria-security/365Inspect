$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-OWAPersonalBookings {
    Try {
        $owaPolicies = @(Get-OwaMailboxPolicy -ErrorAction Stop)

        if ($owaPolicies.Count -eq 0) { Return $null }

        if ($owaPolicies[0].PSObject.Properties.Name -notcontains 'PersonalBookingsDisabled') { Return $null }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($policy in $owaPolicies) {
            if ($policy.PersonalBookingsDisabled -eq $true) { continue }

            $rawValue = if ($null -ne $policy.PersonalBookingsDisabled) { "$($policy.PersonalBookingsDisabled)" } else { '(not set)' }
            $rows.Add([PSCustomObject]@{
                    Name  = "$($policy.Name)"
                    Prop  = [PSCustomObject]@{
                        'PersonalBookingsDisabled' = $rawValue
                        'PersonalBookingsState'    = 'Available to assigned users'
                    }
                    State = ''
                })
        }

        if ($rows.Count -eq 0) { Return $null }

        # Corroborating signal: EWS access restrictions in the org config stop being
        # honored for Personal Bookings on August 5, 2026 (MC1418559).
        $ewsRestricted = $false
        Try {
            $orgConfig = Get-OrganizationConfig -ErrorAction Stop
            $ewsAllowCount = @($orgConfig.EwsAllowList | Where-Object { $_ }).Count
            $ewsBlockCount = @($orgConfig.EwsBlockList | Where-Object { $_ }).Count
            $ewsRestricted = ($orgConfig.EwsEnabled -eq $false) -or
                             (-not [string]::IsNullOrEmpty("$($orgConfig.EwsApplicationAccessPolicy)")) -or
                             ($ewsAllowCount -gt 0) -or ($ewsBlockCount -gt 0)

            if ($ewsRestricted) {
                $rows.Add([PSCustomObject]@{
                        Name  = 'Organization EWS configuration'
                        Prop  = [PSCustomObject]@{
                            'EwsEnabled'                 = if ($null -ne $orgConfig.EwsEnabled) { "$($orgConfig.EwsEnabled)" } else { '(not configured)' }
                            'EwsApplicationAccessPolicy' = if (-not [string]::IsNullOrEmpty("$($orgConfig.EwsApplicationAccessPolicy)")) { "$($orgConfig.EwsApplicationAccessPolicy)" } else { '(not configured)' }
                            'EwsAllowListEntries'        = $ewsAllowCount
                            'EwsBlockListEntries'        = $ewsBlockCount
                            'RetirementImpact'           = 'EWS-based Personal Bookings restrictions are ignored after August 5, 2026'
                        }
                        State = ''
                    })
            }
        } Catch { }

        $policyCount = @($rows | Where-Object { $_.Name -ne 'Organization EWS configuration' }).Count
        $finding.AffectedObjects = $rows
        $discriminator = if ($ewsRestricted) { 'EwsRestrictionRetiring' } else { 'PersonalBookingsAvailable' }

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

Return Inspect-OWAPersonalBookings
