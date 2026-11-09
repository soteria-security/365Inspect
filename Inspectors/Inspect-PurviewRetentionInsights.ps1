$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-PurviewRetentionInsights {
    Try {
        $policies = $null
        Try {
            $policies = @(Get-RetentionCompliancePolicy -ErrorAction Stop | Where-Object { $_.Enabled -eq $true -and $_.Mode -eq 'Enforce' })
        } Catch { Return $null }

        $workloadMap = @{
            'Exchange'         = @{ Covered = $false; PolicyNames = @() }
            'SharePoint'       = @{ Covered = $false; PolicyNames = @() }
            'OneDrive'         = @{ Covered = $false; PolicyNames = @() }
            'Teams (Channels)' = @{ Covered = $false; PolicyNames = @() }
            'Teams (Chats)'    = @{ Covered = $false; PolicyNames = @() }
        }

        foreach ($policy in $policies) {
            $policyName = $policy.Name
            if ($policy.ExchangeLocation) { $workloadMap['Exchange'].Covered = $true; $workloadMap['Exchange'].PolicyNames += $policyName }
            if ($policy.SharePointLocation) { $workloadMap['SharePoint'].Covered = $true; $workloadMap['SharePoint'].PolicyNames += $policyName }
            if ($policy.OneDriveLocation) { $workloadMap['OneDrive'].Covered = $true; $workloadMap['OneDrive'].PolicyNames += $policyName }
            if ($policy.TeamsChannelLocation) { $workloadMap['Teams (Channels)'].Covered = $true; $workloadMap['Teams (Channels)'].PolicyNames += $policyName }
            if ($policy.TeamsChatLocation) { $workloadMap['Teams (Chats)'].Covered = $true; $workloadMap['Teams (Chats)'].PolicyNames += $policyName }
            if ($policy.Workload -match 'Teams') {
                $workloadMap['Teams (Channels)'].Covered = $true; $workloadMap['Teams (Channels)'].PolicyNames += $policyName
                $workloadMap['Teams (Chats)'].Covered = $true; $workloadMap['Teams (Chats)'].PolicyNames += $policyName
            }
        }

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($workload in $workloadMap.Keys) {
            if (-not $workloadMap[$workload].Covered) {
                $rows.Add([PSCustomObject]@{
                    Name  = $workload
                    Prop  = [PSCustomObject]@{
                        'Workload'            = $workload
                        'CoverageStatus'      = 'No active retention policy'
                        'ActivePoliciesCount' = [string]$policies.Count
                        'RegulatoryRisk'      = 'Content in this workload has no enforced retention or deletion schedule'
                        'Action'              = "Create a retention policy in Purview compliance portal scoped to $workload"
                    }
                    State = ''
                })
            }
        }

        if ($rows.Count -gt 0) {
            $finding.AffectedObjects = $rows
        }

        If (@($finding.AffectedObjects | Where-Object { $null -ne $_ }).Count -gt 0) { Return $finding }
    }
    Catch {
        Write-Warning "Error message: $($_.Exception.Message)"
        $message = $_.ToString(); $exception = $_.Exception; $strace = $_.ScriptStackTrace
        $failingline = $_.InvocationInfo.Line; $positionmsg = $_.InvocationInfo.PositionMessage
        $pscommandpath = $_.InvocationInfo.PSCommandPath; $failinglinenumber = $_.InvocationInfo.ScriptLineNumber
        $scriptname = $_.InvocationInfo.ScriptName
        Write-Verbose "Write to log"
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $pscommandpath -stacktrace $strace
        Write-Verbose "Errors written to log"
        Return $null
    }
}

Return Inspect-PurviewRetentionInsights
