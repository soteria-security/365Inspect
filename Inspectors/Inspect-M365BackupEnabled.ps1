$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1'

. $errorHandling

Function Inspect-M365BackupEnabled {
    Try {
        $baseUri = "https://graph.microsoft.com/beta/solutions/backupRestore"
        $backupConfig = $null
        Try {
            $backupConfig = Invoke-MgGraphRequest -Uri $baseUri -Method GET -ErrorAction Stop
        } Catch { Return $null }

        if ($null -eq $backupConfig) { Return $null }

        $workloads = @(
            @{ Label = 'Exchange Online (Mailboxes)'; PolicyUri = "$baseUri/exchangeProtectionPolicies" },
            @{ Label = 'OneDrive for Business'; PolicyUri = "$baseUri/oneDriveForBusinessProtectionPolicies" },
            @{ Label = 'SharePoint Online'; PolicyUri = "$baseUri/sharePointProtectionPolicies" }
        )

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($workload in $workloads) {
            $policies = $null
            Try {
                $resp = Invoke-MgGraphRequest -Uri $workload.PolicyUri -Method GET -ErrorAction Stop
                $policies = @($resp.value | Where-Object { $_.status -eq 'active' })
            } Catch { $policies = @() }

            if ($policies.Count -eq 0) {
                $rows.Add([PSCustomObject]@{
                    Name  = $workload.Label
                    Prop  = [PSCustomObject]@{
                        'Workload'     = $workload.Label
                        'BackupStatus' = 'No active protection policy'
                        'RiskExposure' = 'Content cannot be restored from backup if encrypted, deleted, or corrupted'
                        'Action'       = "Enable M365 Backup for $($workload.Label) in Microsoft 365 admin center > Settings > Microsoft 365 Backup"
                    }
                    State = ''
                })
            }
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

Return Inspect-M365BackupEnabled
