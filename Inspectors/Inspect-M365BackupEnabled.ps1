$ErrorActionPreference = "Stop"
$WarningPreference = "Continue"

$errorHandling = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Write-ErrorLog.ps1')

. $errorHandling

$licenseError = (Join-Path (Get-Item $PSScriptRoot).Parent.FullName 'Resolve-LicenseError.ps1')

. $licenseError

Function Inspect-M365BackupEnabled {
    Try {
        $baseUri = "https://$(@($global:graphURI))/beta/solutions/backupRestore"
        $backupConfig = $null
        $errorMark = $Error.Count
        Try {
            $backupConfig = Invoke-MgGraphRequest -Uri $baseUri -Method GET -ErrorAction Stop
        }
        Catch {
            If ((Get-ApiErrorStatus -ErrorRecord $_) -in @(403, 404)) { While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) } }
            Return $null
        }

        if ($null -eq $backupConfig) { Return $null }

        $workloads = @(
            @{ Label = 'Exchange Online (Mailboxes)'; PolicyUri = "$baseUri/exchangeProtectionPolicies" },
            @{ Label = 'OneDrive for Business'; PolicyUri = "$baseUri/oneDriveForBusinessProtectionPolicies" },
            @{ Label = 'SharePoint Online'; PolicyUri = "$baseUri/sharePointProtectionPolicies" }
        )

        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($workload in $workloads) {
            $policies = $null
            $errorMark = $Error.Count
            Try {
                $resp = Invoke-MgGraphRequest -Uri $workload.PolicyUri -Method GET -ErrorAction Stop
                $policies = @($resp.value | Where-Object { $_.status -eq 'active' })
            }
            Catch {
                $policies = @()
                If ((Get-ApiErrorStatus -ErrorRecord $_) -in @(403, 404)) { While ($Error.Count -gt $errorMark) { $Error.RemoveAt(0) } }
            }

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

        If (@($finding.AffectedObjects).Count -gt 0) {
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
        Write-ErrorLog -message $message -exception $exception -scriptname $scriptname -failinglinenumber $failinglinenumber -failingline $failingline -pscommandpath $pscommandpath -positionmsg $positionmsg -stacktrace $strace
        Write-Verbose "Errors written to log"
        Throw
    }
}

Return Inspect-M365BackupEnabled
