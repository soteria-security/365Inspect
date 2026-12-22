$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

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

        $ewsRestricted = $false
        $errorMark2 = $Error.Count
        Try {
            $orgConfig = Get-OrganizationConfig -ErrorAction Stop
            $ewsAllowCount = @($orgConfig.EwsAllowList | Where-Object { $_ }).Count
            $ewsBlockCount = @($orgConfig.EwsBlockList | Where-Object { $_ }).Count
            $accessPolicy = "$($orgConfig.EwsApplicationAccessPolicy)"

            # EwsAllowedAppIDs needs its own call with the retrieval switch. A failure here is
            # recorded as unknown rather than as an empty list, because empty and unreadable
            # lead to opposite conclusions after 2026-10-01.
            $appIdState = 'unknown'
            $appIdCount = 0
            $errorMark = $Error.Count
            Try {
                $ewsPolicyConfig = Get-OrganizationConfig -RetrieveEwsOperationAccessPolicy -ErrorAction Stop
                $appIdCount = @("$($ewsPolicyConfig.EwsAllowedAppIDs)" -split ',' |
                        ForEach-Object { $_.Trim() } |
                        Where-Object { $_ }).Count
                $appIdState = 'read'
            } Catch {
                Write-Warning "Inspect-OWAPersonalBookings: EwsAllowedAppIDs unreadable - $($_.Exception.Message)"
                While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) }
            }

            # Legacy Personal Bookings restriction, corrected to the documented semantics.
            $ewsRestricted = ($orgConfig.EwsEnabled -eq $false) -or
                             ($accessPolicy -eq 'EnforceAllowList') -or
                             ($accessPolicy -eq 'EnforceBlockList' -and $ewsBlockCount -gt 0)

            $transition = if ($orgConfig.EwsEnabled -eq $false) {
                'EWS is already blocked org-wide. The October 1, 2026 transition does not change this tenant.'
            }
            elseif ($null -eq $orgConfig.EwsEnabled) {
                'EwsEnabled is unset. Microsoft sets it to False on October 1, 2026, which blocks EWS for every application in the tenant.'
            }
            elseif ($appIdState -ne 'read') {
                'EwsEnabled is True. EwsAllowedAppIDs could not be read, so the post-October 1, 2026 state cannot be determined from this run.'
            }
            elseif ($appIdCount -eq 0) {
                'EwsEnabled is True with no EwsAllowedAppIDs entries. From October 1, 2026 this becomes a block-all configuration unless an allow list is configured, and Microsoft may generate one from observed tenant usage.'
            }
            else {
                "EwsEnabled is True with $appIdCount EwsAllowedAppIDs entries. From October 1, 2026 only those applications retain EWS access."
            }

            $rows.Add([PSCustomObject]@{
                    Name  = 'Organization EWS configuration'
                    Prop  = [PSCustomObject]@{
                        'EwsEnabled'                 = if ($null -ne $orgConfig.EwsEnabled) { "$($orgConfig.EwsEnabled)" } else { '(not configured)' }
                        'EwsApplicationAccessPolicy' = if (-not [string]::IsNullOrEmpty($accessPolicy)) { $accessPolicy } else { '(not configured)' }
                        'EwsAllowListEntries'        = $ewsAllowCount
                        'EwsBlockListEntries'        = $ewsBlockCount
                        'EwsAllowedAppIDsEntries'    = if ($appIdState -eq 'read') { $appIdCount } else { '(not readable)' }
                        'RetirementImpact'           = 'EWS-based Personal Bookings restrictions are ignored after August 5, 2026'
                        'EwsRetirementTransition'    = $transition
                    }
                    State = ''
                })
        } Catch {
            Write-Warning "Inspect-OWAPersonalBookings: Get-OrganizationConfig failed - $($_.Exception.Message)"
            Write-ErrorLog -message $_.ToString() -exception $_.Exception -scriptname $_.InvocationInfo.ScriptName -failinglinenumber $_.InvocationInfo.ScriptLineNumber -failingline $_.InvocationInfo.Line -pscommandpath $_.InvocationInfo.PSCommandPath -positionmsg $_.InvocationInfo.PositionMessage -stacktrace $_.ScriptStackTrace
            While ($Error.Count -gt $errorMark2) { $Error.RemoveAt(0) }
        }

        $policyCount = @($rows | Where-Object { $_.Name -ne 'Organization EWS configuration' }).Count
        $finding.AffectedObjects = $rows
        $discriminator = if ($ewsRestricted) { 'EwsRestrictionRetiring' } else { 'PersonalBookingsAvailable' }
        If ($discriminator -in @('EwsRestrictionRetiring')) { Return $null }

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

Return Inspect-OWAPersonalBookings
